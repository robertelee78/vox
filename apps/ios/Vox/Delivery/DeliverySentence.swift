// How messages reach this phone (ADR-057 H-9; IO-5, IO-10, IO-12; S6, S8, S10): one general
// sentence, the same wherever it is shown. Vox stores no messages on a service and runs nothing
// while closed; a message is held by a member node that stays on and syncs when Vox is opened, or
// waits until members overlap; a member reads forward from when it joined (ADR-055 FO-5, FO-6).
// No room claims it has, or lacks, a member that stays on: Vox marks no node as always on.
//
// The design's sentence (S8) says neither that a member's node that stays on holds messages nor
// that a message waits until members overlap; IO-5 requires both, so this sentence carries them
// in the design's words around them.

import SwiftUI

struct DeliverySentence: View {
    /// The sentence, on one line: the iPhone proof (`crates/vox-tui/tests/phone_app/delivery.rs`)
    /// reads it from here.
    static let words = "Vox keeps no messages on a server and does nothing while it is closed, so it tells you of nothing then: when you open it, it catches up from the members' nodes that hold new messages and are online, such as a member's node that stays on; a message no online member holds waits until a node that has it and this phone are open at the same time, your posts reach the others the same way, and you read messages posted from when you joined onward."

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            Text("How messages reach this phone").eyebrow().secondaryText()
                .accessibilityAddTraits(.isHeader)
            Text(Self.words)
                .secondaryText()
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("delivery-sentence")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
