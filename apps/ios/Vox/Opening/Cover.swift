// The privacy cover (S3), raised whenever Vox is not the active app (ADR-057 IO-13).

import SwiftUI

/// The privacy cover (S3): the Vox mark on bg.base and nothing else, so the app switcher shows no
/// room, name or text while Vox is not on the screen.
struct Cover: View {
    var body: some View {
        ZStack {
            VoxTokens.Colors.bgBase.ignoresSafeArea()
            Image("VoxMark").resizable().scaledToFit().frame(width: 96, height: 96)
                .accessibilityHidden(true)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityIdentifier("privacy-cover")
    }
}
