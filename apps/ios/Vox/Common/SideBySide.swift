// Controls side by side, one above the other at the accessibility text sizes.

import SwiftUI

/// Its content side by side, or one above the other at the accessibility text sizes, where side by
/// side leaves each too narrow for its words: "Share…" broke as "Sh / are / …" at the largest
/// size (ADR-057 IO-25 ruling 10, Dynamic Type scales every screen).
struct SideBySide<Content: View>: View {
    var spacing: CGFloat = Space.s12
    @ViewBuilder let content: () -> Content
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout = size.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: spacing))
            : AnyLayout(HStackLayout(spacing: spacing))
        layout { content() }
    }
}
