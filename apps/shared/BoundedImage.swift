// An image whose bytes a member chose, drawn within bounds (ADR-028 F-9; ADR-057 H-29): its real
// size is read first, without decoding it, and one too large is refused; one within bounds is
// decoded already scaled to what a screen draws. A size, an announcement or a verified SHA-256
// says nothing of how much memory decoding takes: only this does. The bounds are the ones the Mac
// app drew a Session's images by (`Sessions.swift`), now shared by both apps.

import Foundation
import ImageIO

enum BoundedImage {
    /// What is said of an image refused or unreadable.
    static let refused = "Image is unsupported or exceeds display bounds."

    /// The image `data` holds, decoded within bounds; nil when it is none or too large.
    static func decode(data: Data) -> CGImage? {
        decode(CGImageSourceCreateWithData(data as CFData, nil))
    }

    /// The image in the file at `path`, decoded within bounds; nil when it is none or too large.
    static func decode(path: String) -> CGImage? {
        decode(CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil))
    }

    /// At most 4096 pixels a side and 16 million in all, read from its header; decoded at most
    /// 2048 pixels on its longer side.
    private static func decode(_ source: CGImageSource?) -> CGImage? {
        guard let source,
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int,
              let height = properties[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0, width <= 4096, height <= 4096,
              width * height <= 16_000_000 else { return nil }
        return CGImageSourceCreateThumbnailAtIndex(source, 0, [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: 2048,
            kCGImageSourceShouldCacheImmediately: true
        ] as CFDictionary)
    }
}
