// The composer (S6; ADR-033 CO-1, CO-2): one slim line on bg.raised, the field on bg.overlay with
// a line.hair edge, the To and Urgent menu on the field, and Send, which posts as this node. `@name`
// addresses a member and a leading `!` marks the message urgent, each then shown as a token the
// person can remove (ADR-028 K-4), read by the Mac's rules (`ComposerInput`, apps/shared). A
// refusal is vox-core's sentence under it, and the text stays in the field (E-7).

import PhotosUI
import SwiftUI

struct Composer: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The room's name, as the field's placeholder says it.
    let name: String
    /// The message it replies to, in its thread; empty in General.
    var re = ""
    @State private var text = ""
    @State private var sending = false
    @State private var refusal: String?
    /// The members addressed, by whole fingerprint; empty addresses the room.
    @State private var to: Set<String> = []
    @State private var urgent = false
    /// Whom it can address: the room's other members, by the person's names for them.
    @State private var members: [Addressee] = []
    /// The paperclip's pickers (S26): the system photo picker, which needs no library permission,
    /// and the file importer.
    @State private var choosingPhoto = false
    @State private var photo: PhotosPickerItem?
    @State private var importing = false
    /// What the person picked, waiting for its To: and note.
    @State private var attaching: Attaching?

    private var empty: Bool { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    private func named(_ fingerprint: String) -> String {
        members.first { $0.id == fingerprint }?.name ?? String(fingerprint.prefix(12))
    }

    /// What the menu's button says it addresses, for VoiceOver.
    private var addressed: String {
        let names = to.sorted().map(named)
        return (names.isEmpty ? "To: the room" : "To: " + names.joined(separator: ", "))
            + (urgent ? ", urgent" : "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let refusal {
                StateMark(kind: .danger, words: refusal).accessibilityIdentifier("composer-refusal")
            }
            if urgent || !to.isEmpty {
                ScrollView(.horizontal) {
                    HStack(spacing: Space.s4) {
                        if urgent {
                            token("! Urgent", id: "composer-token-urgent", words: "Remove urgency") {
                                urgent = false
                            }
                        }
                        ForEach(to.sorted(), id: \.self) { fingerprint in
                            token("@\(named(fingerprint))", id: "composer-token-\(fingerprint.prefix(12))",
                                  words: "Remove address to \(named(fingerprint))") {
                                to.remove(fingerprint)
                            }
                        }
                    }
                }
                .scrollIndicators(.hidden)
            }
            HStack(alignment: .bottom, spacing: Space.s8) {
                // The paperclip (S26): a file or an image, shared as this node (F-1).
                Menu {
                    Button("Photos…") { choosingPhoto = true }.accessibilityIdentifier("attach-photos")
                    Button("Files…") { importing = true }.accessibilityIdentifier("attach-files")
                } label: {
                    Image(systemName: "paperclip")
                }
                .accessibilityLabel("Attach")
                .accessibilityIdentifier("composer-attach")
                TextField("Message \(name)", text: $text, axis: .vertical)
                    .lineLimit(1...6)
                    .voxField()
                    .onChange(of: text) { tokenize(finish: false) }
                    .accessibilityLabel("Message \(name), as \(phone.name ?? "")")
                    .accessibilityIdentifier("composer-field")
                Menu {
                    Toggle("Urgent", isOn: $urgent).accessibilityIdentifier("composer-urgent")
                    Section("To") {
                        Button("To: the room") { to = [] }.accessibilityIdentifier("composer-to-room")
                        ForEach(members) { member in
                            Toggle("To: \(member.name)", isOn: Binding(
                                get: { to.contains(member.id) },
                                set: { if $0 { to.insert(member.id) } else { to.remove(member.id) } }
                            ))
                            .accessibilityIdentifier("composer-to-\(member.id.prefix(12))")
                        }
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel(addressed)
                .accessibilityIdentifier("composer-to")
                if sending {
                    ProgressView().accessibilityLabel("sending…")
                        .accessibilityIdentifier("composer-sending")
                } else {
                    Button("Send") { send() }
                        .buttonStyle(.voxPrimary)
                        .disabled(empty)
                        .accessibilityIdentifier("composer-send")
                }
            }
        }
        .padding(Space.s8)
        .raisedSurface()
        // The members, and the names they are shown by, are read again when they may have changed:
        // the room opening (a saved room reopens after the node), an arrival (a member joining), a
        // trust given (an alias), the node opening.
        .task(id: "\(phone.rooms.first { $0.id == room }?.open == true) \(phone.arrivals[room, default: 0]) \(phone.offers.count) \(phone.generation)") {
            await readMembers()
        }
        .photosPicker(isPresented: $choosingPhoto, selection: $photo, matching: .images)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item, .folder]) { picked in
            switch picked {
            case let .success(url): attaching = Attaching(source: .file(url))
            case let .failure(error): refusal = sentence(error)
            }
        }
        .onChange(of: photo) {
            guard let item = photo else { return }
            photo = nil
            let generation = phone.generation
            Task {
                do {
                    guard let data = try await item.loadTransferable(type: Data.self) else {
                        refusal = "The photo could not be read."
                        return
                    }
                    if generation == phone.generation {
                        attaching = Attaching(source: .photo(data, item.sharedName))
                    }
                } catch {
                    if generation == phone.generation { refusal = sentence(error) }
                }
            }
        }
        .sheet(item: $attaching) {
            AttachSheet(phone: phone, room: room, re: re, attaching: $0, members: members, to: to,
                        urgent: urgent)
        }
        // Stopped: the draft, its addresses and a file waiting to be shared are cleared, not only
        // covered (IO-13).
        .onChange(of: phone.generation) {
            text = ""
            to = []
            urgent = false
            refusal = nil
            members = []
            choosingPhoto = false
            importing = false
            photo = nil
            attaching = nil
        }
    }

    /// A removable token: the effect chosen, never a second copy of syntax that Send reads again.
    private func token(_ title: String, id: String, words: String,
                       remove: @escaping () -> Void) -> some View {
        Button(action: remove) {
            HStack(spacing: Space.s4) {
                Text(title).lineLimit(1)
                Image(systemName: "xmark")
            }
            .font(Theme.small)
            .padding(.horizontal, Space.s8)
            .padding(.vertical, Space.s4)
            .background(RoundedRectangle(cornerRadius: Radius.control).fill(VoxTokens.Colors.bgPanel))
            .cardOutline()
        }
        .buttonStyle(.plain)
        .accessibilityLabel(words)
        .accessibilityIdentifier(id)
    }

    /// The room's other members, by the person's names for them, else the names they present.
    private func readMembers() async {
        let generation = phone.generation
        guard let roster = try? await phone.roster(room), generation == phone.generation else { return }
        members = roster.filter { $0.fingerprint != phone.fingerprint }.map {
            Addressee(id: $0.fingerprint,
                      name: !$0.name.isEmpty ? $0.name
                          : !$0.presentedName.isEmpty ? $0.presentedName : String($0.fingerprint.prefix(12)))
        }
    }

    /// Turn completed `@name` and leading `!` into tokens (`finish` completes the last word too).
    private func tokenize(finish: Bool) {
        let parsed = ComposerInput.tokens(text, members: members, finish: finish)
        if parsed.text != text { text = parsed.text }
        to.formUnion(parsed.to)
        if parsed.urgent { urgent = true }
    }

    private func send() {
        guard !sending else { return }
        tokenize(finish: true)
        guard !empty else { return }
        sending = true
        refusal = nil
        let draft = text
        let said = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let addressed = to.sorted()
        let marked = urgent
        Task {
            do {
                try await phone.post(said, to: room, re: re, addressed: addressed, urgent: marked)
                // Only what was sent is cleared, as the Mac clears it: what the person changed
                // while it was sending stays.
                if text == draft { text = "" }
                if to.sorted() == addressed { to = [] }
                if urgent == marked { urgent = false }
            } catch {
                refusal = sentence(error)
            }
            sending = false
        }
    }
}

/// A member the composer can address.
struct Addressee: Mentionable, Identifiable {
    let id: String
    let name: String
}
