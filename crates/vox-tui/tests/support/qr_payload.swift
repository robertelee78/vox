// Apparatus for `crates/vox-tui/tests/phone_app/room_menu.rs`: the text of every QR code in the
// image at the path given (a simulator screenshot), one a line, read with Core Image's detector as
// a scanning app reads it. It decides nothing; the proof compares what it reads.

import CoreImage
import Foundation

guard CommandLine.arguments.count == 2,
      let image = CIImage(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])) else {
    FileHandle.standardError.write(Data("APPARATUS: no image at the path given\n".utf8))
    exit(2)
}
let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                          options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
for feature in detector?.features(in: image) ?? [] {
    if let text = (feature as? CIQRCodeFeature)?.messageString { print(text) }
}
