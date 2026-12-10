// Vox for iPhone (ADR-057): the phone is its own node, in this app's process. One navigation
// stack, Rooms its root and You beside it (IO-25 ruling 1). The app follows the system's light or
// dark appearance (IO-22): its colours are the generated token colour sets, which carry both.
//
// It asks for no notification permission and registers for no push or background work (IO-10,
// IO-11): it does nothing while it is not on the screen.

import SwiftUI

@main
struct VoxApp: App {
    @StateObject private var phone = Phone()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView(phone: phone, covered: scenePhase != .active)
                .tint(VoxTokens.Colors.textPrimary)
        }
        .onChange(of: scenePhase) { _, now in
            switch now {
            case .active: phone.foreground()
            // Locked, or another app on the screen: the node stops (IO-13). A brief interruption
            // (the app switcher, a system sheet) only raises the cover.
            case .background: phone.background()
            default: break
            }
        }
    }
}
