// A member's node card, opened from Room details (S8; ADR-028 K-3, K-5, K-16, K-26): its
// fingerprint, its name and trust both ways, and what the person may do about it: Trust… when it is
// not in the keyring (S9, the Trust sheet), Compare… its fingerprint group by group, and Remove…
// from this room (S30, at its confirmation). As the Mac's inspector does with a member.

import SwiftUI

struct MemberCard: View {
    @ObservedObject var phone: Phone
    let room: String
    let roomName: String
    let member: Member
    let trust: Trust
    @State private var trusting = false
    @State private var comparing = false
    @State private var removing = false
    @Environment(\.dismiss) private var dismiss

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
                    TrustMark(name: Phone.shown(member), trust: trust)
                    Text(trust.sentence(Phone.shown(member))).secondaryText()
                        .fixedSize(horizontal: false, vertical: true)
                    FingerprintView(fingerprint: member.fingerprint)
                    if !trust.inKeyring {
                        Button("Trust…") { trusting = true }
                            .buttonStyle(.voxPrimary)
                            .accessibilityIdentifier("member-trust")
                    }
                    Button("Compare…") { comparing.toggle() }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("member-compare-open")
                    if comparing {
                        CompareField(fingerprint: member.fingerprint, name: Phone.shown(member),
                                     id: "member")
                    }
                    Button("Remove…", role: .destructive) { removing = true }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("member-remove")
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle(Phone.shown(member))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("member-done")
                }
            }
        }
        .presentationDetents([.large])
        .sheet(isPresented: $trusting) { TrustSheet(phone: phone, offer: offer) }
        .sheet(isPresented: $removing) {
            Membership(phone: phone, room: room, name: roomName, removing: member.fingerprint)
        }
        // The node stopped or opened again: the card is for a node read under the stopped one.
        .onChange(of: phone.generation) { dismiss() }
    }
}
