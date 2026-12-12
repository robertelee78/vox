// A room's link, for someone else to join with (ADR-028 W-5, R-4): the link, its QR code for
// another phone to scan, Copy and Share…, and that the passphrase goes another way. The QR code
// holds the link alone, never the passphrase (ADR-057 IO-13, IO-23). Shown in Room details (S8)
// and at the top of a room this phone has just created (S20).

import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

struct RoomLinkCard: View {
    @ObservedObject var phone: Phone
    let room: String
    @ObservedObject private var links = RoomLinks.shared
    @State private var link: RoomLink?
    @State private var failure: String?
    @State private var said: String?

    /// What the link is read again on: the room, the node opening again (its routes and port may
    /// be new) and the room's anchors changing.
    private struct Read: Equatable {
        let room: String
        let generation: Int
        let anchors: Int
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            Text("Room link").eyebrow().secondaryText()
            if let link {
                Text(link.url).font(Theme.mono).textSelection(.enabled)
                    .accessibilityIdentifier("room-link-url")
                if let code = Self.qr(link.url) {
                    Image(uiImage: code)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: 220)
                        .accessibilityLabel("The room link as a QR code")
                }
                if !link.note.isEmpty { Text(link.note).secondaryText() }
                Button("Copy") {
                    UIPasteboard.general.string = link.url
                    said = RoomMenuWords.linkCopied
                }
                .buttonStyle(VoxButtonStyle())
                .accessibilityIdentifier("room-link-copy")
                ShareLink("Share…", item: link.url)
                    .buttonStyle(VoxButtonStyle())
                    .accessibilityIdentifier("room-link-share")
            } else if let failure {
                StateMark(kind: .danger, words: failure).accessibilityIdentifier("room-link-failure")
            } else {
                ProgressView()
            }
            Text(RoomMenuWords.passphraseApart).secondaryText()
            if let said { Text(said).accessibilityIdentifier("room-link-said") }
        }
        .padding(Space.s12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .cardOutline()
        .task(id: Read(room: room, generation: phone.generation, anchors: links.revision[room, default: 0])) {
            // Nothing stale is offered while the link is read again; a read the next one
            // replaced (its task cancelled) shows nothing.
            (link, failure, said) = (nil, nil, nil)
            do {
                let read = try await phone.acting.link(room: room)
                guard !Task.isCancelled else { return }
                link = read
            } catch {
                guard !Task.isCancelled else { return }
                failure = sentence(error)
            }
        }
    }

    /// `text` as a QR code, one pixel a module, scaled up by the view without smoothing.
    private static func qr(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        guard let image = filter.outputImage,
              let drawn = CIContext().createCGImage(image, from: image.extent) else { return nil }
        return UIImage(cgImage: drawn)
    }
}

/// Moves each time a room's anchors are changed on this phone: a link shown for it is read again,
/// since the routes it carries changed.
@MainActor final class RoomLinks: ObservableObject {
    static let shared = RoomLinks()
    @Published private(set) var revision: [String: Int] = [:]

    func changed(_ room: String) { revision[room, default: 0] += 1 }
}

/// The rooms this phone created since the app opened: each opens with its link at the top of
/// General (S20).
@MainActor var createdRooms: Set<String> = []
