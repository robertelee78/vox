// A file or image shared in a room (S26; ADR-057 H-29, IO-20; ADR-028 F-1–F-11): its card in the
// timeline, the sheet that shares one the person picked, and the image opened full screen. The
// card's states and words are the Mac's `FileCard` (MainWindow.swift), with Show in Finder dropped;
// the sheet's are the Mac's `AttachSheet` (Attach.swift). New for the phone: its serving sentence,
// since a phone runs no daemon and serves its share only while Vox is open (IO-20).
//
// A copy is opened (Quick Look, the image full screen) or saved only once the node holds it
// verified: the node keeps a pull only when its size and SHA-256 match the announcement (F-4,
// F-11). What a card opened is closed, and an image's decoded pixels dropped, when the node stops
// (IO-13).

import PhotosUI
import QuickLook
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// The phone's serving sentence (S26, IO-20).
let servedWhileOpen = "Served from this phone while Vox is open: members pull it then."

/// A file offer's card: the thumbnail (F-9) or the file glyph, its name, size and note, and where
/// this node's copy stands, with at most one way on.
struct FileCard: View {
    @ObservedObject var phone: Phone
    let room: String
    let message: RoomMessage
    let file: FileOffer
    /// This node's verified copy, as the node last said.
    let pulled: String?
    /// The pull not done, as the node last said.
    let pulling: PullState?
    var readBy: [String] = []
    var whereabouts: String? = nil
    /// A Download asked for here: its copy, or why not.
    @State private var got: String?
    @State private var refused: String?
    @State private var asking = false
    @State private var looking: URL?
    @State private var viewing: Viewing?

    private var copy: String? { got ?? pulled }
    private var mine: Bool { message.author == phone.fingerprint }
    private var sharer: String { message.writer(me: phone.fingerprint) }
    private var size: String { ByteCountFormatter.string(fromByteCount: Int64(file.size), countStyle: .file) }

    /// "Addressed to studio": whom it is for, when not the whole room (F-1: the room sees it too).
    private var addressed: String? {
        guard !file.to.isEmpty else { return nil }
        var names: [String] = []
        for to in file.to {
            let node = to.split(separator: "/").first.map(String.init) ?? to
            let name: String
            if node == phone.fingerprint {
                name = "you"
            } else if node == message.author, !message.authorName.isEmpty {
                name = message.authorName
            } else if let offered = phone.offers.first(where: { $0.fingerprint == node }),
                      !offered.presentedName.isEmpty {
                name = offered.presentedName
            } else {
                name = String(node.prefix(12))
            }
            if !names.contains(name) { names.append(name) }
        }
        return "Addressed to " + names.joined(separator: ", ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(spacing: Space.s8) {
                Text(message.writer(me: phone.fingerprint)).fontWeight(.bold)
                    .accessibilityIdentifier("author-\(message.id)")
                Text(TimelineTime.short(message.createdMillis))
                    .font(Theme.small).monospacedDigit().secondaryText()
                if message.urgent { StateMark(kind: .attention, words: "urgent") }
                if message.to.contains(phone.fingerprint) { Text("to you").eyebrow() }
            }
            HStack(alignment: .top, spacing: Space.s12) {
                preview
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text(file.name).fontWeight(.bold)
                    Text(size).secondaryText()
                    if !file.note.isEmpty { Text(file.note).font(Theme.text) }
                    if let addressed {
                        Text(addressed).secondaryText()
                            .accessibilityIdentifier("file-addressed-\(message.id)")
                    }
                    state
                }
            }
            .padding(Space.s8)
            .cardOutline()
            if mine {
                if !readBy.isEmpty {
                    Text("read by \(readBy.joined(separator: ", "))").font(Theme.small).secondaryText()
                        .accessibilityIdentifier("read-by-\(message.id)")
                } else if let whereabouts {
                    Text(whereabouts).font(Theme.small).secondaryText()
                        .accessibilityIdentifier("whereabouts-\(message.id)")
                }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(sharer): \(file.folder ? "folder" : "file") \(file.name), \(size)"
            + (file.note.isEmpty ? "" : ", \(file.note)"))
        .accessibilityIdentifier("message-\(message.id)")
        .quickLookPreview($looking)
        .fullScreenCover(item: $viewing) { ImageViewer(viewing: $0) }
        // Stopped: what was opened is closed, and what was asked here forgotten (IO-13).
        .onChange(of: phone.generation) {
            looking = nil
            viewing = nil
            got = nil
            refused = nil
            asking = false
        }
    }

    /// The thumbnail its share announced (F-9), which opens the verified image full screen; else
    /// the file or folder glyph.
    @ViewBuilder private var preview: some View {
        if let image = message.image, let thumb = UIImage(data: image.thumb) {
            let drawn = Image(uiImage: thumb)
                .resizable()
                .aspectRatio(CGFloat(image.width) / CGFloat(max(image.height, 1)), contentMode: .fit)
                .frame(maxWidth: 160, maxHeight: 120)
                .clipShape(RoundedRectangle(cornerRadius: Radius.control))
                .accessibilityLabel("image \(image.width) by \(image.height)")
            if let copy {
                Button { viewing = Viewing(path: copy, name: file.name) } label: { drawn }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("image-open-\(message.id)")
            } else {
                drawn.accessibilityIdentifier("thumb-\(message.id)")
            }
        } else {
            Image(systemName: file.folder ? "folder" : "doc")
                .font(Theme.glyph)
                .accessibilityHidden(true)
        }
    }

    /// Where this node's copy stands.
    @ViewBuilder private var state: some View {
        if mine {
            Text(servedWhileOpen).secondaryText()
                .accessibilityIdentifier("file-served-\(message.id)")
        } else if let copy {
            HStack(spacing: Space.s12) {
                if !file.folder {
                    Button("Quick Look") { looking = URL(fileURLWithPath: copy) }
                        .accessibilityIdentifier("file-look-\(message.id)")
                }
                // The system share sheet: Save to Files and the rest ask where (F-11).
                ShareLink("Save a Copy…", item: URL(fileURLWithPath: copy))
                    .accessibilityIdentifier("file-save-\(message.id)")
            }
            .buttonStyle(VoxButtonStyle())
        } else if let progress {
            HStack(spacing: Space.s8) {
                ProgressView(value: Double(progress.bytes), total: Double(max(progress.of, 1)))
                    .frame(maxWidth: 160)
                Text("\(ByteCountFormatter.string(fromByteCount: Int64(progress.bytes), countStyle: .file)) of "
                    + ByteCountFormatter.string(fromByteCount: Int64(progress.of), countStyle: .file))
                    .secondaryText()
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("file-state-\(message.id)")
        } else if let why = refused ?? failed {
            VStack(alignment: .leading, spacing: Space.s4) {
                StateMark(kind: .danger, words: "Not pulled: \(why)").textSelection(.enabled)
                    .accessibilityIdentifier("file-state-\(message.id)")
                Button("Try Again") { download() }
                    .buttonStyle(VoxButtonStyle())
                    .accessibilityIdentifier("file-retry-\(message.id)")
            }
        } else {
            switch pulling {
            case .waiting:
                Text("Waiting for \(sharer) to come online.").secondaryText()
                    .accessibilityIdentifier("file-state-\(message.id)")
            case .pulling, .failed, nil:
                if !file.sharerTrusted {
                    VStack(alignment: .leading, spacing: Space.s4) {
                        Text("From a node not in your keyring").secondaryText()
                            .accessibilityIdentifier("file-state-\(message.id)")
                        Button("Download Anyway") { download() }
                            .buttonStyle(VoxButtonStyle())
                            .accessibilityIdentifier("file-download-\(message.id)")
                    }
                } else {
                    Button("Download") { download() }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("file-download-\(message.id)")
                }
            }
        }
    }

    /// How much of it has come: while the node pulls it, or once Download is asked here.
    private var progress: (bytes: UInt64, of: UInt64)? {
        if case let .pulling(bytes, of) = pulling { return (bytes, of) }
        return asking ? (0, file.size) : nil
    }

    /// Why the node's own pull of it failed, in its words.
    private var failed: String? {
        if case let .failed(why) = pulling { return why }
        return nil
    }

    /// Pull it now (Download, Try Again): the node keeps it only verified.
    private func download() {
        guard !asking else { return }
        asking = true
        refused = nil
        let generation = phone.generation
        Task {
            do {
                let path = try await phone.download(room, entry: message.id)
                guard generation == phone.generation else { return }
                got = path
            } catch {
                guard generation == phone.generation else { return }
                refused = sentence(error)
            }
            asking = false
        }
    }
}

/// A verified image the person opened.
struct Viewing: Identifiable {
    let path: String
    let name: String
    var id: String { path }
}

/// A verified image, full screen, drawn from the node's copy: its pixels are read when it opens
/// and dropped when it closes.
struct ImageViewer: View {
    let viewing: Viewing
    @State private var image: UIImage?
    @State private var unreadable = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Group {
                if let image {
                    Image(uiImage: image)
                        .resizable()
                        .aspectRatio(contentMode: .fit)
                        .accessibilityLabel("image \(Int(image.size.width * image.scale)) by "
                            + "\(Int(image.size.height * image.scale))")
                        .accessibilityIdentifier("image-viewer")
                } else if unreadable {
                    StateMark(kind: .danger, words: "This copy cannot be drawn as an image.")
                        .accessibilityIdentifier("image-unreadable")
                } else {
                    ProgressView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .contentSurface()
            .navigationTitle(viewing.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("image-close")
                }
            }
        }
        .task {
            let path = viewing.path
            let read = await Task.detached { UIImage(contentsOfFile: path) }.value
            image = read
            unreadable = read == nil
        }
    }
}

/// What the person picked to share, waiting for its To: and note.
struct Attaching: Identifiable {
    enum Source {
        /// A file or folder from the file importer: its URL, security-scoped.
        case file(URL)
        /// A photo from the photo picker: its bytes and the name it is shared under.
        case photo(Data, String)
    }

    let id = UUID()
    let source: Source

    var name: String {
        switch source {
        case let .file(url): return url.lastPathComponent
        case let .photo(_, name): return name
        }
    }
}

/// To: and note for a picked file, then Share (S26, the Mac's `AttachSheet`): the note, the
/// addressees and the urgent flag travel in the share itself (F-1). It says before it is shared
/// that the phone serves it only while Vox is open, and what a member is told otherwise (IO-20).
struct AttachSheet: View {
    @ObservedObject var phone: Phone
    let room: String
    let re: String
    let attaching: Attaching
    let members: [Addressee]
    @State private var to: Set<String>
    @State private var urgent: Bool
    @State private var note = ""
    @State private var sharing = false
    @State private var refusal: String?
    @Environment(\.dismiss) private var dismiss

    init(phone: Phone, room: String, re: String, attaching: Attaching, members: [Addressee],
         to: Set<String>, urgent: Bool) {
        self.phone = phone
        self.room = room
        self.re = re
        self.attaching = attaching
        self.members = members
        _to = State(initialValue: to)
        _urgent = State(initialValue: urgent)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    VStack(alignment: .leading, spacing: Space.s8) {
                        Text("TO").eyebrow().secondaryText()
                        if members.isEmpty {
                            Text("No one else is in this room yet.").secondaryText()
                        }
                        ForEach(members) { member in
                            Toggle(member.name, isOn: Binding(
                                get: { to.contains(member.id) },
                                set: { if $0 { to.insert(member.id) } else { to.remove(member.id) } }
                            ))
                            .accessibilityIdentifier("attach-to-\(member.id.prefix(12))")
                        }
                        Text(to.isEmpty ? "For the whole room." : "For the members ticked; the room sees it too.")
                            .secondaryText()
                    }
                    Toggle("Urgent", isOn: $urgent).accessibilityIdentifier("attach-urgent")
                    TextField("Note (optional)", text: $note, axis: .vertical)
                        .voxField()
                        .accessibilityLabel("Note")
                        .accessibilityIdentifier("attach-note")
                    VStack(alignment: .leading, spacing: Space.s4) {
                        Text(servedWhileOpen)
                        Text("While Vox is closed, a member who pulls it is told this phone could "
                            + "not be reached, and theirs waits until you open Vox again.")
                            .secondaryText()
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("attach-serving")
                    if sharing {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Sharing \(attaching.name)…")
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("attach-sharing")
                    }
                    if let refusal {
                        StateMark(kind: .danger, words: refusal).accessibilityIdentifier("attach-refusal")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Share \(attaching.name)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.accessibilityIdentifier("attach-cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Share") { share() }
                        .disabled(sharing)
                        .accessibilityIdentifier("attach-send")
                }
            }
        }
        .interactiveDismissDisabled(sharing)
    }

    private func share() {
        guard !sharing else { return }
        sharing = true
        refusal = nil
        let (recipients, text, marked) = (to.sorted(), note, urgent)
        let generation = phone.generation
        Task {
            do {
                switch attaching.source {
                case let .file(url):
                    try await phone.share(url, scoped: true, in: room, re: re, to: recipients,
                                          note: text, urgent: marked)
                case let .photo(data, name):
                    try await phone.share(data, named: name, in: room, re: re, to: recipients,
                                          note: text, urgent: marked)
                }
                if generation == phone.generation { dismiss() }
            } catch {
                if generation == phone.generation { refusal = sentence(error) }
            }
            sharing = false
        }
    }
}

extension PhotosPickerItem {
    /// The name a picked photo is shared under: "Photo", with its type's extension.
    var sharedName: String {
        let ext = supportedContentTypes.first?.preferredFilenameExtension
        return ext.map { "Photo.\($0)" } ?? "Photo"
    }
}
