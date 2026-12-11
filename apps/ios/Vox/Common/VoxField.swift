// Text fields in the app's tokens.

import SwiftUI

extension View {
    /// A text field drawn in the tokens: bg.overlay with a line.hair edge, as the composer field is
    /// (ADR-033 CO-1), so its text reads in the app's colours whatever the system's appearance.
    func voxField() -> some View {
        textFieldStyle(.plain)
            .padding(Space.s8)
            .background(RoundedRectangle(cornerRadius: Radius.control).fill(VoxTokens.Colors.bgOverlay))
            .overlay(RoundedRectangle(cornerRadius: Radius.control).stroke(VoxTokens.Colors.lineHair))
    }
}
