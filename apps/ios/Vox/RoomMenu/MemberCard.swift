// A member's node card, opened from Room details (S8; ADR-028 K-3, K-5, K-16, K-26): its
// fingerprint, its name and trust both ways, and the keyring actions, as the Mac's `NodeCard`:
// Trust… when it is not in the keyring (S9, the Trust sheet), Compare… its fingerprint group by
// group, and Remove… from the keyring when it is in it. Removing it from the keyring leaves its
// room membership alone (removing a member from the room is Remove or Readmit Member, S30). Each
// keyring change passes the passphrase gate as the Trust sheet's does (K-11 to K-13); after one,
// the card reads the member again and shows its trust and name as they are now. A read that
// fails says the change was saved and the card could not be refreshed, in the node's words, and
// no trust is shown as current until a read shows it.

import SwiftUI

struct MemberCard: View {
    @ObservedObject var phone: Phone
    let room: String
    /// Room details reads the room again: its rows show a keyring change made here. Nil once it
    /// shows them, else why not, in the node's words.
    let changed: @MainActor () async -> String?
    /// The member and its trust as last read: from Room details, then again after a change here.
    @State private var member: Member
    @State private var trust: Trust
    /// Whether `trust` is the node's as last read: not while the member is read again after a
    /// change here, nor after such a read failed.
    @State private var current = true
    @State private var trusting = false
    @State private var comparing = false
    /// Remove… chosen: what it does is said, and done only when confirmed (E-5).
    @State private var removing = false
    /// The node said the identity passphrase is needed for the removal.
    @State private var needed = false
    @State private var passphrase = ""
    @State private var working = false
    @State private var did: String?
    @State private var failed: String?
    @Environment(\.dismiss) private var dismiss

    init(phone: Phone, room: String, member: Member, trust: Trust,
         changed: @escaping @MainActor () async -> String?) {
        self.phone = phone
        self.room = room
        self.changed = changed
        _member = State(initialValue: member)
        _trust = State(initialValue: trust)
    }

    private var name: String { Phone.shown(member) }

    /// Its offer when the node offers it, else one naming it as it presents itself.
    private var offer: OfferInfo {
        phone.offers.first { $0.fingerprint == member.fingerprint }
            ?? OfferInfo(presentedName: member.presentedName, fingerprint: member.fingerprint,
                         rooms: [], why: [], trustedBy: [], said: "")
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    if current {
                        TrustMark(name: name, trust: trust)
                            .accessibilityIdentifier("member-trust-mark")
                        Text(trust.sentence(name)).secondaryText()
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    FingerprintView(fingerprint: member.fingerprint)
                    if current && !trust.inKeyring {
                        Button("Trust…") { trusting = true }
                            .buttonStyle(.voxPrimary)
                            .accessibilityIdentifier("member-trust")
                    }
                    Button("Compare…") { comparing.toggle() }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("member-compare-open")
                    if comparing {
                        CompareField(fingerprint: member.fingerprint, name: name, id: "member")
                    }
                    if current && trust.inKeyring {
                        Button("Remove…", role: .destructive) { removing = true }
                            .buttonStyle(VoxButtonStyle())
                            .accessibilityIdentifier("member-remove")
                        if removing { removal }
                    }
                    if let did {
                        Text(did).accessibilityIdentifier("member-did")
                    }
                    if let failed {
                        StateMark(kind: .danger, words: failed).accessibilityIdentifier("member-failed")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle(name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("member-done")
                }
            }
        }
        .presentationDetents([.large])
        .interactiveDismissDisabled(working)
        // Trusted from here, the card and Room details read the member again before the Trust
        // sheet says it is done, so what it says and what they show agree; or it says they could
        // not be.
        .sheet(isPresented: $trusting) {
            TrustSheet(phone: phone, offer: offer, trusted: { await shown() })
        }
        // The node stopped or opened again: the card is for a node read under the stopped one,
        // and nothing typed in it is kept.
        .onChange(of: phone.generation) { dismiss() }
    }

    /// Remove it from the keyring: what that does said first (the Mac's `Effects.removing`,
    /// without its services clause: the phone binds no service), the identity passphrase asked
    /// when the node says it is needed, done only when confirmed.
    @ViewBuilder private var removal: some View {
        Text("Removing \(name): it reads nothing you write from now on, and you read nothing it "
            + "writes. What it already read stays read. Your sender key is rotated, and everyone "
            + "you still trust is re-keyed.")
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier("member-remove-effect")
        if needed {
            VStack(alignment: .leading, spacing: Space.s8) {
                Text("keyring: locked").font(Theme.mono)
                Text("Type your identity passphrase to remove \(name).").secondaryText()
                SecureField("Identity passphrase", text: $passphrase)
                    .textContentType(.oneTimeCode)
                    .voxField()
                    .accessibilityLabel("Identity passphrase, to remove \(name)")
                    .accessibilityIdentifier("keyring-passphrase")
            }
        }
        Button("Remove", role: .destructive) { untrust() }
            .buttonStyle(VoxButtonStyle())
            .disabled(working)
            .accessibilityIdentifier("member-remove-confirm")
        if working {
            HStack(spacing: Space.s8) {
                ProgressView()
                Text("Updating your keyring…")
            }
            .accessibilityElement(children: .combine)
        }
    }

    private func untrust() {
        guard !working else { return }
        working = true
        (did, failed) = (nil, nil)
        // The field as typed, empty included: an identity may have no passphrase (V030-36).
        let typed: String? = needed ? passphrase : nil
        passphrase = ""
        let removed = name
        let generation = phone.generation
        Task {
            do {
                try await phone.untrust(member.fingerprint, passphrase: typed)
                guard phone.generation == generation else { return }
                (removing, needed) = (false, false)
                // Said done once the card and Room details show what the node holds now; the
                // card says itself when they could not be.
                let unrefreshed = await shown()
                guard phone.generation == generation else { return }
                if unrefreshed == nil {
                    did = "Removed \(removed) from your keyring. Your sender key is rotated, and "
                        + "everyone you still trust is re-keyed."
                }
            } catch VoxError.PassphraseNeeded {
                guard phone.generation == generation else { return }
                needed = true
            } catch {
                guard phone.generation == generation else { return }
                failed = sentence(error)
            }
            working = false
        }
    }

    /// After a keyring change made here was saved, the card and Room details read the member
    /// again. Nil once both show what the node holds now; else what the card says instead of
    /// done, which is returned for the Trust sheet to say too.
    private func shown() async -> String? {
        let generation = phone.generation
        let card = await reread()
        let details = await changed()
        let unrefreshed = card.map { "The change was saved; this card could not be refreshed: \($0)" }
            ?? details.map { "The change was saved; Room details could not be refreshed: \($0)" }
        // A read the node stopping or opening again overtook says nothing on the card.
        if phone.generation == generation { failed = unrefreshed }
        return unrefreshed
    }

    /// Read the member again, as Room details reads it: its alias and its trust both ways now.
    /// Nil once the card shows them; else why not, in the node's words.
    private func reread() async -> String? {
        let generation = phone.generation
        current = false
        do {
            let observed = try await phone.acting.roomMemberObservation(room: room)
            guard phone.generation == generation else {
                return "Your node stopped or opened again before the member was read."
            }
            guard let now = observed.members.first(where: { $0.fingerprint == member.fingerprint })
            else { return "The room's members, read now, do not include \(name)." }
            member = now
            trust = Trust.of(inKeyring: !now.name.isEmpty,
                             trustsYou: observed.inbound.contains(now.fingerprint))
            current = true
            return nil
        } catch {
            return sentence(error)
        }
    }
}
