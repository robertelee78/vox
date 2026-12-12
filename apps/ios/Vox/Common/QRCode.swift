// A QR code drawn on the phone (S2, S10; ADR-057 IO-23, ADR-028 K-1, H-33): made on the device
// with CoreImage's QR generator, from the exact text given (for a node, its bare fingerprint, as
// Copy Fingerprint gives it and `vox id` prints it). Dark modules on `text.primary` in dark and on
// `bg.overlay` in light, as the design says (S2).

import CoreImage.CIFilterBuiltins
import SwiftUI

struct QRCode: View {
    /// What the code holds.
    let text: String
    /// What it is, for VoiceOver: "QR code of this node's fingerprint".
    let label: String
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        if let modules = Self.modules(text) {
            Image(modules, scale: 1, label: Text(label))
                .renderingMode(.template)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .foregroundStyle(scheme == .dark ? VoxTokens.Colors.bgBase : VoxTokens.Colors.textPrimary)
                .frame(width: 200, height: 200)
                .padding(Space.s16)
                .background(scheme == .dark ? VoxTokens.Colors.textPrimary : VoxTokens.Colors.bgOverlay)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(label)
        }
    }

    private static let context = CIContext()

    /// The code's dark modules, opaque, on nothing: one pixel each, drawn in a colour by the view.
    private static func modules(_ text: String) -> CGImage? {
        let code = CIFilter.qrCodeGenerator()
        code.message = Data(text.utf8)
        code.correctionLevel = "M"
        let invert = CIFilter.colorInvert()
        invert.inputImage = code.outputImage
        let mask = CIFilter.maskToAlpha()
        mask.inputImage = invert.outputImage
        guard let image = mask.outputImage else { return nil }
        return context.createCGImage(image, from: image.extent)
    }
}
