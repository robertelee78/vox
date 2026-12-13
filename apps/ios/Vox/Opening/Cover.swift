// The privacy cover (S3), raised whenever Vox is not the active app (ADR-057 IO-13).

import SwiftUI
import UIKit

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

/// The cover in a window of its own, above the app's window: a sheet, a menu or a confirmation
/// dialog is presented over the app's views, so a cover drawn among them would sit under it. One
/// window above them all covers every presentation, now and in any screen added later. The
/// system keyboard is above every app window, so raising the cover also ends editing: the
/// keyboard, and its candidate bar's text, go away, and no field takes focus back by itself when
/// the cover comes down.
@MainActor
final class CoverWindow {
    private var window: UIWindow?

    /// Raise the cover, or take it down.
    func show(_ up: Bool) {
        guard up else {
            window?.isHidden = true
            window = nil
            return
        }
        guard window == nil, let scene = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene }).first else { return }
        for shown in scene.windows { shown.endEditing(true) }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        let cover = UIHostingController(rootView: Cover())
        cover.view.backgroundColor = .clear
        window.rootViewController = cover
        window.isHidden = false
        self.window = window
    }
}
