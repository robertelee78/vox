// A QR code drawn by the app (ADR-057 IO-23; on the phone S2 and S10, H-33; on the Mac, the
// pairing code of Create Pairing Code, H-37): made on the device with CoreImage's QR generator,
// from exactly the text given, byte for byte (for a node, its bare fingerprint, as Copy Fingerprint
// gives it and `vox id` prints it; for a computer, its `vox-computer://` pairing code).
//
// Error correction M, the generator's usual level, or L when the text is too long for M: L's
// smaller code keeps each module larger, and a screen does not smudge or tear. Text longer than
// any QR code holds (2,953 bytes, version 40 at L) makes no QR code: `init` gives nil, and the
// screen says so beside the text, which is still there to copy and paste. Dark modules on a
// light ground in light and in dark, as cameras read them: `text.primary` on `bg.overlay` in
// light, `bg.base` on `text.primary` in dark (S2).

import CoreImage.CIFilterBuiltins
import SwiftUI

struct QRCode: View {
    /// What it is, for VoiceOver: "QR code of this node's fingerprint".
    let label: String
    /// The code's side in points, without the quiet zone around it.
    let side: CGFloat
    private let modules: CGImage
    @Environment(\.colorScheme) private var scheme

    /// A code holding exactly `text`; nil when `text` is longer than any QR code holds.
    init?(text: String, label: String, side: CGFloat = 200) {
        guard let modules = Self.modules(text) else { return nil }
        self.label = label
        self.side = side
        self.modules = modules
    }

    var body: some View {
        Image(modules, scale: 1, label: Text(label))
            .renderingMode(.template)
            .interpolation(.none)
            .resizable()
            .scaledToFit()
            .foregroundStyle(scheme == .dark ? VoxTokens.Colors.bgBase : VoxTokens.Colors.textPrimary)
            .frame(width: side, height: side)
            .padding(Space.s16)
            .background(scheme == .dark ? VoxTokens.Colors.textPrimary : VoxTokens.Colors.bgOverlay)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(label)
    }

    private static let context = CIContext()

    /// The code's dark modules, opaque, on nothing: one pixel each, drawn in a colour by the view.
    /// Nil when even L cannot hold `text` (the generator then gives no image).
    private static func modules(_ text: String) -> CGImage? {
        let code = CIFilter.qrCodeGenerator()
        code.message = Data(text.utf8)
        code.correctionLevel = "M"
        var drawn = code.outputImage
        if drawn == nil {
            code.correctionLevel = "L"
            drawn = code.outputImage
        }
        guard let drawn else { return nil }
        let invert = CIFilter.colorInvert()
        invert.inputImage = drawn
        let mask = CIFilter.maskToAlpha()
        mask.inputImage = invert.outputImage
        guard let image = mask.outputImage else { return nil }
        return context.createCGImage(image, from: image.extent)
    }
}
