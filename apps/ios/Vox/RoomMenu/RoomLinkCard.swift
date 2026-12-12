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
    @State private var link: RoomLink?
    @State private var failure: String?
    @State private var said: String?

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
                        .accessibilityIdentifier("room-link-qr")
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
        // Read under the node as it is open now, and again every three seconds while shown, as
        // the Mac reads a room's anchors again: what the link carries changes when any admin
        // changes the room's anchors, or this node's routes change. Nothing read under the
        // stopped node is kept.
        .task(id: "\(room)/\(phone.generation)") {
            (link, failure, said) = (nil, nil, nil)
            while !Task.isCancelled {
                do {
                    let read = try await phone.acting.link(room: room)
                    guard !Task.isCancelled else { return }
                    if read.url != link?.url || read.note != link?.note { (link, said) = (read, nil) }
                    failure = nil
                } catch {
                    guard !Task.isCancelled else { return }
                    (link, failure) = (nil, sentence(error))
                }
                try? await Task.sleep(for: .seconds(3))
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

/// The rooms this phone created since the app opened: each opens with its link at the top of
/// General (S20).
@MainActor var createdRooms: Set<String> = []
