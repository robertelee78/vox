// Long Session text a page at a time (ADR-029 DR-1.1): an entry's Details and an OMP tool's body,
// shown whole across pages split at Unicode boundaries, never cut. The Mac's Session timeline and
// the iPhone's Session screen show it the same way.

import SwiftUI

/// Bounded, Unicode-safe pages preserve all native text without rendering code. Markdown is
/// inline only, its line breaks kept; a link opens only if it is http or https.
struct PagedSemanticText: View {
    let text: String
    let markdown: Bool
    @State private var page = 0
    private let pageCharacters = 4096
    private var pages: Int { max(1, (text.count + pageCharacters - 1) / pageCharacters) }
    private var segment: String {
        let start = text.index(text.startIndex, offsetBy: min(page * pageCharacters, text.count))
        let end = text.index(start, offsetBy: pageCharacters, limitedBy: text.endIndex) ?? text.endIndex
        return String(text[start..<end])
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if markdown, let rendered = try? AttributedString(
                markdown: segment,
                options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)
            ) {
                Text(rendered).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    .environment(\.openURL, OpenURLAction { url in
                        ["http", "https"].contains(url.scheme?.lowercased() ?? "") ? .systemAction : .discarded
                    })
            } else {
                Text(segment).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            if pages > 1 {
                HStack {
                    Button("Previous") { page = max(0, page - 1) }.disabled(page == 0)
                    Text("Page \(page + 1) of \(pages)").secondaryText()
                    Button("Next") { page = min(pages - 1, page + 1) }.disabled(page + 1 >= pages)
                }
            }
        }
        .onChange(of: text) { _ in page = min(page, pages - 1) }
    }
}
