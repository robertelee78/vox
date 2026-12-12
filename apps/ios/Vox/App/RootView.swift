// What the app shows for where the phone's node is (`Phone.phase`), and the one navigation stack
// (ADR-057 IO-25 ruling 1): Rooms is its root, everything else is pushed from it as a `Screen`
// (`Router.swift`) or shown as a sheet over it.

import SwiftUI

struct RootView: View {
    @ObservedObject var phone: Phone
    /// The app is not the active one (locked, switching apps): the privacy cover is up (S3).
    let covered: Bool
    /// Where the person is in the stack; kept across a lock, so the unlock returns them there
    /// (IO-25 ruling 7).
    @State private var path: [Screen] = []
    /// The privacy cover, above every sheet, menu and dialog as well as the screens (S3).
    @State private var cover = CoverWindow()

    var body: some View {
        content
            .task { phone.foreground() }
            .onChange(of: covered || phone.phase == .stopped, initial: true) { _, up in
                cover.show(up)
            }
            // A node erased leaves nothing to return to: the next node starts at Rooms.
            .onChange(of: phone.phase) { _, now in
                if now == .welcome { path = [] }
            }
    }

    @ViewBuilder private var content: some View {
        switch phone.phase {
        case .welcome, .making:
            Welcome(phone: phone)
        case .made:
            NodeReady(phone: phone)
        case let .unopenable(said):
            Unopenable(phone: phone, said: said)
        case .erasing:
            Erasing(phone: phone)
        case .stopped, .opening, .open, .unlockNeeded:
            NavigationStack(path: $path) {
                Rooms(phone: phone, path: $path)
                    .navigationDestination(for: Screen.self) { $0.view(phone: phone, path: $path) }
            }
            .sheet(isPresented: .constant(phone.phase == .unlockNeeded)) {
                Unlock(phone: phone).interactiveDismissDisabled()
            }
        }
    }
}
