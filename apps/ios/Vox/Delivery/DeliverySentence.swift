// How messages reach this phone (ADR-057 H-9; IO-5, IO-10, IO-12; S6, S10): one short general
// statement, the decider's words (ADR-057 Amendment 2 (a) 1), the same wherever it is shown. Vox
// keeps no messages on a service and runs nothing while closed; a message is held by a member's
// node that stayed on and is caught up when Vox is opened, or waits until members overlap. No room
// claims it has, or lacks, a member that stays on: Vox marks no node as always on.

import SwiftUI

struct DeliverySentence: View {
    /// The statement: the decider's words (ruling R25), which the iPhone proof
    /// (`crates/vox-tui/tests/phone_app/delivery.rs`) compares the screen with.
    static let words = "Vox keeps no messages on a server. When you open Vox, it catches up from any member's node that stayed on; if none did, a message waits until a node that has it and this phone are open at the same time. While Vox is closed, nothing arrives and nothing alerts you."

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
