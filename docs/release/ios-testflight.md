# The iPhone app on TestFlight (ADR-057 H-21, H-25)

The iPhone app reaches testers through a public TestFlight link, after Apple's beta review
(ADR-057 IO-7). This file is the decider's, in order: what he must have, the one command, what
App Store Connect then asks, and what goes on the issue. On 2026-12-12 a signed export and
Apple's validation of it were run with his account (section 1); nothing has been uploaded as a
build. The upload, the export-compliance answer and Apple's review are his.

**One upload.** By the decider's choice of 2026-12-12, H-21's upload and H-25's are the same
upload: one build, final v0.5.0, uploaded once the Room menu (H-31) and Sessions are in and the
final simulator journey (H-24) is green, from the commit that journey proved. ADR-057 IO-19's
separate early chat build is not made; a note to the ADR is to follow.

**The stop rule.** If Apple's review asks for a change to Vox's privacy or trust model (push, a
server, an account, a way around trust), work stops and the decider decides; no fallback is
chosen without him (IO-7).

## 1. What the decider must have

1. **Apple Developer Program membership.** He has it: he has released apps before.
2. **A key, or Xcode signed in. No new key per app.** App Store Connect API keys belong to the
   team (team keys) or to one person (individual keys), never to an app: "Team API keys are
   applied across all apps, so app access can't be limited for an API key"
   ([App Store Connect API](https://developer.apple.com/help/app-store-connect/get-started/app-store-connect-api/)).
   A team key he already has works for Vox as it does for his other apps, if its role is enough:
   - Uploading a build needs Account Holder, Admin, App Manager or Developer
     ([Upload builds](https://developer.apple.com/help/app-store-connect/manage-builds/upload-builds/)).
   - The command also signs with Xcode's automatic signing, which makes the distribution
     profile and, if needed, the certificate. In Apple's role table Admin has full access to
     certificates and provisioning profiles; App Manager and Developer have it only when a person
     is given access to Certificates, Identifiers & Profiles in Users and Access
     ([Apple Developer Program roles](https://developer.apple.com/help/account/access/roles/)).
     A team key's role is chosen when it is made and cannot be edited afterwards (same API page),
     so the key for this command is a **team key with the Admin role**. A key with a lesser role
     has not been tried.
   - Or no key at all: signed in to Xcode with his own Apple Account (Xcode › Settings ›
     Accounts), as Account Holder, he leaves the three key values unset and the command signs and
     uploads as that account.

   A key's `.p8` downloads once; keep it outside the repository, readable by him only
   (`chmod 600`), with its Key ID and the Issuer ID shown above the keys.

   **What this Mac already has** (looked at read-only on 2026-12-12, by name only): an App Store
   Connect API key file (`AuthKey_<Key ID>.p8`) in `~/.private_keys`. The Developer ID
   certificates and keys beside it sign the Mac app outside the App Store; they cannot sign an
   iPhone app.

   **Done on 2026-12-12:**
   - The decider chose to sign with his Xcode-signed-in account, and `--export --version 0.5.0
     --build 1` at source commit `266213dbb` signed and exported the app on this Mac (not
     uploaded). That registered the App ID `us.vox.app` and made the App Store profile ("iOS Team
     Store Provisioning Profile").
   - He created the app record for `us.vox.app` in App Store Connect (item 3).
   - Apple's validation of that signed `.ipa` passed: `xcrun altool --validate-app` (section 2)
     returned "VERIFY SUCCEEDED with no errors". Validation uploads no build. It does not
     establish what Apple checks only while processing an uploaded build: the scan for
     non-public API use (the app's `quinn-udp` calls Apple's private `sendmsg_x`/`recvmsg_x`, a
     risk he accepted on 2026-09-25), export compliance (section 3a), or TestFlight's beta review.

   What remains is his go for `--upload` from the commit H-24 proves, then the TestFlight steps
   (sections 3 to 5).
3. **What is per app: the App ID and the app record**, made once. In Certificates, Identifiers &
   Profiles, an explicit App ID for **`us.vox.app`** (kept by his choice of 2026-12-12; the Mac
   app's identifier too), with no capability added: the app uses no push, no background mode, no
   App Group and no iCloud. Then in App Store Connect, Apps, +, New App: platform iOS, bundle ID
   `us.vox.app`, any SKU, and a name, which must be unique on the App Store (the home-screen name
   stays "Vox" whatever it is). A record's bundle ID cannot change after its first build.
4. **The icon.** `apps/ios/Vox/Assets.xcassets/AppIcon.appiconset/AppIcon.png` is committed,
   made by `scripts/brand-icon.sh` from the approved mark (`assets/brand/vox-mark.svg`, ADR-028
   L-10): bg.base to every edge, 1024 px, no alpha channel, the mark 15% larger than the Mac
   icon's proportions. Approved 2026-12-12 (the option he chose: "2: the same, 15% larger").
5. **This Mac**: Xcode 27 (the iOS 27 SDK), and the Rust targets
   `rustup target add aarch64-apple-ios aarch64-apple-darwin`.

## 2. The command

From a clone with a clean tree, at the commit H-24's journey proved:

```sh
VOX_APPLE_TEAM_ID=ABCDE12345 \
VOX_ASC_KEY_ID=KEYID12345 \
VOX_ASC_ISSUER_ID=00000000-0000-0000-0000-000000000000 \
VOX_ASC_KEY_PATH="$HOME/.appstoreconnect/private_keys/AuthKey_KEYID12345.p8" \
scripts/ios-testflight.sh --upload --version 0.5.0 --build 1
```

(Signed in to Xcode instead of a key: only `VOX_APPLE_TEAM_ID`.)

There are three modes and no default:

| Mode | What it does | Contacts Apple |
|---|---|---|
| `--unsigned` | builds the node's device slice and an unsigned archive; version and build default to the workspace version and 1 | No |
| `--export --version V --build N` | the same, signed with automatic signing and exported as an `.ipa` for App Store Connect; uploads nothing | Yes: to sign (profile and certificate) |
| `--upload --version V --build N` | the same, signed and uploaded to App Store Connect | Yes: to sign and to upload |

- **Version** is what testers see: `0.5.0`.
- **Build** is his to choose: higher than every build of that version App Store Connect already
  holds (its TestFlight tab lists them). The first upload of 0.5.0 is `1`; an upload after a fix
  is `2`, and so on. App Store Connect identifies each build by it.

Each mode checks that the archived app is `us.vox.app` at that version and build, with no
background mode, and (when signed) reads the signed entitlements and refuses push
(`aps-environment`) or entitlements it cannot read. Xcode's output is shown with the Team ID, the
key's IDs and its path replaced by `[redacted]`. Everything the command writes is under
`target/ios-testflight/<version>-<build>/`; Xcode keeps the profile and certificate it makes
where it keeps its own. It ends with the delivery record, also saved there as `delivery.txt`:

```text
source commit <40 hex>
version 0.5.0
build 1
mode upload
outcome signed and uploaded to App Store Connect; it processes the build next
at <UTC time>
```

**Before `--upload`**, look at what the final build calls (section 3d): run `--unsigned` at the
same commit and the `nm` line there; a required-reason API it lists that the manifest lacks is to
be added first.

**Optionally, before `--upload`**, have Apple validate the signed `.ipa` that `--export` made,
without uploading a build. The password is an app-specific password for his Apple Account
(account.apple.com, Sign-In and Security). Both come from the environment, so neither is written
in the repository; the password is never an argument either, since altool reads it from the
environment itself (`@env:`):

```sh
export VOX_APPLE_ID=...           # his Apple Account's email, typed in this shell only
export VOX_APP_PASSWORD=...       # the app-specific password
xcrun altool --validate-app -t ios \
  -f target/ios-testflight/<version>-<build>/export/Vox.ipa \
  -u "$VOX_APPLE_ID" -p @env:VOX_APP_PASSWORD
```

"VERIFY SUCCEEDED with no errors" is the pass. It covers what validation checks, not the checks
Apple runs while processing an uploaded build (above, section 1).

## 3. What App Store Connect asks, and the answers

After the upload App Store Connect processes the build (an email says when). The build then shows
**Missing Compliance** in the TestFlight tab until the export-compliance question below is
answered, because the app's Info.plist carries no `ITSAppUsesNonExemptEncryption` key yet; the
upload itself is not blocked by it
([Provide export compliance information for beta builds](https://developer.apple.com/help/app-store-connect/test-a-beta-version/provide-export-compliance-information-for-beta-builds/)).

### 3a. Export compliance

**In plain words.** This is a reading of the facts against Apple's own definitions, not legal
advice; the answer is his, given in App Store Connect.

1. It is paperwork Apple asks of every app that uses encryption, because the build is uploaded to
   Apple in the US and US export rules then apply. It asks nothing about strength and asks him to
   weaken nothing; Vox's cryptography, post-quantum included, does not change for it.
2. Every algorithm Vox uses is a published standard (IETF RFCs, NIST FIPS) or a published
   specification (Signal's, an IRTF draft), and Vox carries its own implementation in the app
   rather than calling iOS's. By Apple's definitions that is the case **"standard encryption
   algorithms not provided by Apple's operating system"**, not "proprietary": Apple calls
   non-standard only cryptography "not adopted or approved by a duly recognized international
   standards body ... and haven't otherwise been published".
3. For that case Apple's table names one document, a French encryption declaration, and
   requires it only if the app is distributed on the App Store in France. Whatever his answers
   make required must be uploaded before the build is submitted for TestFlight review
   ([Determine and upload app encryption documentation](https://developer.apple.com/help/app-store-connect/manage-app-information/determine-and-upload-app-encryption-documentation/)).
4. On the US side, BIS says publicly available encryption source code is not subject to its rules
   (the EAR), with a notification only for "non-standard cryptography"; Vox's source is public
   under the MIT licence. A free mass-market app is likewise not subject to them once it has been
   classified, by a self-classification with a yearly report or by BIS.
5. So the matching answers are: yes, it uses encryption; it implements standard algorithms
   itself; not proprietary; and whether it is to be on the App Store in France.

**What the app bundles.** All of it is in the Rust node linked into the app
(`VoxFFI.xcframework`, `crates/vox-core`, `Cargo.toml` `[workspace.dependencies]`). Apple's own
cryptography is used only for the Keychain and file Data Protection, which hold the remembered
passphrase and protect the app's files (`crates/vox-ffi/swift/VoxNodeProfile.swift`).

| What | Algorithms and their standard | Implemented by (bundled) |
|---|---|---|
| Transport between nodes: QUIC with TLS 1.3, key exchange pinned to the hybrid group X25519MLKEM768 | TLS 1.3 (RFC 8446); QUIC (RFC 9000); X25519MLKEM768 (RFC 10024, Standards Track, August 2026); AES-GCM and ChaCha20-Poly1305 TLS suites | `quinn` 0.11, `rustls` 0.23 with the `aws-lc-rs` provider (AWS-LC, C and assembly), `rustls-post-quantum`; self-signed certificates by `rcgen`, read by `x509-parser` |
| HTTPS client for link cards (`vox_core::node::card`), linked in but not reached from the phone: its posts send `NodeCommand::SendText`, which fetches no card | TLS 1.2 and 1.3 with Mozilla's root list (`webpki-roots`) | `reqwest` 0.12 with `rustls`, the `ring` provider (C and assembly) |
| Identity and signatures | Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204), composite | `ed25519-dalek`, `ml-dsa` (RustCrypto, Rust) |
| Pairwise channel: PQXDH and the Double Ratchet (Signal's published specifications) | X25519 (RFC 7748), ML-KEM-768 (FIPS 203), HKDF-SHA-256 (RFC 5869), HMAC-SHA-256 (RFC 2104), AES-256-GCM (NIST SP 800-38D) | `x25519-dalek`, `ml-kem`, `hkdf`, `hmac`, `aes-gcm` (Rust) |
| Rooms: Sender Keys (Signal's construction) | HMAC-SHA-256 chain, AES-256-GCM, Ed25519 and ML-DSA signatures | as above |
| Joining a room with its passphrase | CPace over Ristretto255 with SHA-512 (IRTF CFRG Internet-Draft `draft-irtf-cfrg-cpace`); Equihash (200,9) proof of work over BLAKE2b (RFC 7693) | `curve25519-dalek`, `sha2`, `equihash`, `blake2b_simd` (Rust) |
| Storage at rest | Argon2id (RFC 9106), AES-256-GCM | `argon2`, `aes-gcm` (Rust) |
| Hashes and identifiers | SHA-256 and SHA-512 (FIPS 180-4); SHA-3 and SHAKE (FIPS 202), inside ML-KEM and ML-DSA; SHA-1 only as the OpenPGP v4 key identifier | `sha2`, `sha3`, `shake`, `sha1` (Rust) |

The source is public under the MIT licence (github.com/robertelee78/vox).

**The sources.**

- Apple, what each answer requires:
  [Export compliance documentation for encryption](https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption/)
  ("Your app uses an industry standard algorithm, not provided within the Apple operating
  system: Upload your French encryption declaration in App Store Connect", footnoted "only
  required if you're distributing your app on the App Store in France"; proprietary algorithms
  also need a US CCATS).
- Apple, the definition of non-standard, and France's controls (ANSSI):
  [Overview of export compliance](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance/).
- Apple, the Info.plist key and the year-end self-classification report it mentions:
  [Complying with Encryption Export Regulations](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations),
  [ITSAppUsesNonExemptEncryption](https://developer.apple.com/documentation/bundleresources/information-property-list/itsappusesnonexemptencryption).
- BIS:
  [Encryption items not subject to the EAR](https://www.bis.gov/learn-support/encryption-controls/encryption-items-not-subject-to-ear),
  [15 CFR 742.15](https://www.ecfr.gov/current/title-15/section-742.15) ((b)(2): the
  notification is for source code that performs "non-standard cryptography"),
  [Mass market](https://www.bis.gov/learn-support/encryption-controls/mass-market),
  [Annual self-classification](https://www.bis.gov/learn-support/encryption-controls/annual-self-classification)
  (a CSV to `crypt-supp8@bis.doc.gov` and `enc@nsa.gov` by 1 February for the year's exports).
- The hybrid group: [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (Standards
  Track). CPace: [draft-irtf-cfrg-cpace](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/)
  (an active Internet-Draft). Signal's specifications:
  [PQXDH](https://signal.org/docs/specifications/pqxdh/),
  [the Double Ratchet](https://signal.org/docs/specifications/doubleratchet/).

**After he answers.** Once no document is pending, the answer is to go into the app's Info.plist
so App Store Connect stops asking for each build: `INFOPLIST_KEY_ITSAppUsesNonExemptEncryption`
in the `Vox` target's build settings, `NO` where no documentation is needed, or `YES` with
`INFOPLIST_KEY_ITSEncryptionExportComplianceCode` set to the code Apple gives after approving a
document. Until then the key stays out and App Store Connect asks for each build.

### 3b. Test Information (TestFlight tab, Additional, Test Information)

Drafts for him to approve or change. They describe final v0.5.0 as it is to be; each line is to
be checked against the build before it is submitted.

**Beta App Description**

> Vox is private chat between people and their agents, with no account and no server of ours.
> This phone holds its own Vox node: its keys and its rooms stay on the phone. Make a room or join
> one with its link and passphrase, read, post, share files, and answer the questions (asks)
> people and agents put to you. Pair the phone with your computers to see and steer your agents'
> Sessions: approve, reject, answer, prompt and interrupt. A member reads you only after you
> trust each other.
>
> Vox has no notifications: the app uses no Apple push and no background refresh, sends no
> device token to anyone, and catches up when you open it. Messages reach a closed phone only
> through a room member that stays on, or when you are both open together.
>
> Requires an iPhone on iOS 27 or later.

**Feedback Email**: his choice.

**What to Test** (per build)

> Make a node and a room, or join a room from its link and passphrase. Read and post; share a
> file; answer an ask. Pair with a computer running Vox and approve an agent's Session step. Lock
> the phone, unlock it, and see the app catch up. Tell us anything that is unclear, slow or wrong.

### 3c. Beta App Review Information

Sign-in required: **No**. Vox has no account and no sign-in.

**Review Notes** (draft). A reviewer can use the app alone once New Room has landed (H-31, not
merged yet); the New Room step is to be checked against that build.

> Vox has no account, no sign-in and no server operated by us. Each phone runs its own Vox node.
>
> 1. Open Vox and tap Make Node. Type any name; the identity passphrase is optional.
> 2. Tap + (top right), New Room…, and name the room. It opens.
> 3. Post a message; it appears in the room.
>
> Other members (people, or agents on a computer running Vox) join with the room's link and
> passphrase, and members read each other only after they trust each other: that is Vox's
> privacy model. Asks (questions to you) and agent Sessions come from such members, so they need
> a second device to appear.
>
> The app has no notifications, no push and no background refresh: it catches up when opened.
> It asks for the camera only to scan a QR code (optional: a link can be pasted), and iOS may ask
> for local-network access when the app reaches a member's computer on the same network.
> Contact: [NAME, PHONE, EMAIL].

### 3d. Privacy

The App Privacy answers ("Manage app privacy") are **Data Not Collected**. Apple's definition:
"'Collect' refers to transmitting data off the device in a way that allows you and/or your
third-party partners to access it for a period longer than what is necessary to service the
transmitted request in real time"
([App privacy details](https://developer.apple.com/app-store/app-privacy-details/)). The evidence:

- The app has no analytics, crash reporter or other third-party SDK (no such dependency in
  `Cargo.lock`, `apps/ios` or `apps/shared`), no push and no background mode (the command's
  archive check, and the phone journey's claim 1 in `crates/vox-tui/tests/ffi_swift_proof.rs`).
- The node connects only to the peers of rooms the person joins or makes, the computers the
  person pairs, and anchors the person configures; no host is built in (no address or host name
  in `crates/vox-core/src`, `crates/vox-ffi/src`, `apps/ios` or `apps/shared` other than
  documentation links). What it sends them is end-to-end encrypted for the room's members.
- Reaching a member on the same network uses iOS's local-network permission, asked with the
  reason "Vox connects directly to your other computers and to room members on this network."
  (`NSLocalNetworkUsageDescription`). That is a connection, not collection.
- This holds for his own anchor only if it keeps no record of the phones it relays beyond
  relaying; he is to confirm that before answering.

TestFlight itself sends Apple the crash reports and feedback testers choose to send; that is
Apple's, not the app's.

The same statement (no data collected; no Apple push, no background refresh, no device token
sent to anyone: IO-7, IO-10, IO-11) is to be on the page he gives as the Privacy Policy URL, if
App Store Connect asks for one.

**The privacy manifest** (`apps/ios/Vox/PrivacyInfo.xcprivacy`, in the app bundle): tracking no,
no tracking domain, no collected data type, and the required-reason APIs the app's executable
imports, each with Apple's reason
([Describing use of required reason API](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api)).
The node is a static library linked into the executable, so the app's one manifest covers it.
Read from the archive built at this file's commit:

| Category | Imported, and from where | Reason |
|---|---|---|
| File timestamp | `stat`, `fstat`, `fstatat`, `lstat`: the node's own files in the app's container (Rust `std::fs` metadata, the store) | C617.1: files inside the app container |
| Disk space | `statvfs`: `vox_core::node::pulls::free_space`; a pull refuses, and says so, when it would leave less than its reserve | E174.1: enough space to write, with behaviour the person sees |

Not imported, so not declared: `mach_absolute_time` and `systemUptime` (Rust's `Instant` uses
`clock_gettime`, which is not on Apple's list), `NSUserDefaults` (`apps/shared/Theme.swift`'s
text size is not used by the phone and is stripped), the active-keyboard APIs, and the
`getattrlist`/`statfs` families. The final build is to be looked at again before upload: light
and dark kept in `@AppStorage` would be `NSUserDefaults` (CA92.1), and files a person picks
(H-29) would need 3B52.1 on file timestamps. On the archive `--unsigned` made:

```sh
nm -u target/ios-testflight/<version>-<build>/Vox.xcarchive/Products/Applications/Vox.app/Vox |
  grep -E '^_(f?stat(at|fs|vfs)?|lstat|statv?fs|f?getattrlist(at|bulk)?|mach_absolute_time)$|NSUserDefaults|systemUptime|activeInputModes'
```

## 4. External testers and the public link

In the TestFlight tab: an internal group first (Apple requires one), then an external group; add
the build to it with What to Test, and Submit Review. When the review passes, Create Public Link
in that group, choose Filter by Criteria, and add iPhone with "Newer than or equal to" iOS 27, so
the link admits only iPhones on iOS 27 or later; the app is iPhone only
(`TARGETED_DEVICE_FAMILY = 1`, deployment target 27.0), so no iPad can install it
([Invite external testers](https://developer.apple.com/help/app-store-connect/test-a-beta-version/invite-external-testers/)).

## 5. What goes on the issue

On #1638 and #1642 (the one upload serves both):

- The delivery record the command printed (source commit, version, build, outcome).
- The export-compliance answer filed, any document uploaded, and Apple's response.
- Apple's beta review outcome, with its words if it asked for anything.
- The install: the public link installed on a physical iPhone (its model and iOS version), a room
  joined from it, and a real Session prompt approved from it (H-25).
- The v0.5.0 GitHub release names this TestFlight build; the IPA stays out of the desktop release
  assets (`scripts/check-release-assets.sh`).

Signing material (the `.p8`, its IDs, certificates) goes nowhere in the repository, an issue or a
log.

## 6. Decider items

1. **The store name**: unique on the App Store; the home-screen name stays "Vox".
2. **The export-compliance answer** (section 3a), given in App Store Connect.
3. **The texts**: the Beta App Description, What to Test, the review notes, the feedback email
   and the review contact.
4. **Privacy**: a page for the Privacy Policy URL if App Store Connect asks for one, and his word
   that his anchor keeps no record of the phones it relays, before answering Data Not Collected.

## 7. Troubleshooting

- **`error: exportArchive Copy failed`, EXPORT FAILED** (after provisioning succeeded). Xcode's
  distribution step copies with `/usr/bin/rsync`, which starts its other side by name from
  `PATH`; with Homebrew's rsync first in `PATH`, that side refuses Apple's options
  (`IDEDistributionPipeline.log`: "rsync: on remote machine: --extended-attributes: unknown
  option … [server=3.5.1]"). Seen on this Mac on 2026-12-12; the script now runs the export and
  the upload with `/usr/bin` first in `PATH`.
