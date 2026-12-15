// What a person types into a composer, as addresses and urgency (ADR-028 K-4; ADR-033 CO-2):
// shared by the Mac app and the iPhone app (apps/shared), so both read `@name` and a leading `!`
// alike.

import Foundation

/// A member the composer can address: its whole fingerprint and the name it is shown by.
protocol Mentionable {
    var id: String { get }
    var name: String { get }
}

/// Convert completed person-input syntax to exact targets. A partial alias stays editable;
/// submission also completes the final word. Unknown or ambiguous names remain ordinary text.
enum ComposerInput {
    static func tokens<M: Mentionable>(_ input: String, members: [M], finish: Bool)
        -> (text: String, to: Set<String>, urgent: Bool) {
        var text = input, urgent = false, leading = true
        let aliases = Dictionary(grouping: members, by: { $0.name.lowercased() })
        var addressed: Set<String> = [], removed: [Range<String.Index>] = []
        var start = text.startIndex
        while start < text.endIndex {
            if text[start].isWhitespace { start = text.index(after: start); continue }
            let end = text[start...].firstIndex(where: \.isWhitespace) ?? text.endIndex
            var content = start
            // Consume the complete leading syntax once. After removing its token, sending
            // must not find another leading ! left behind by a pasted "!! @name message".
            if leading {
                while content < end, text[content] == "!" {
                    urgent = true
                    content = text.index(after: content)
                }
            }
            let word = text[content..<end]
            if (end < text.endIndex || finish), word.first == "@" {
                let alias = word.dropFirst().trimmingCharacters(in: .punctuationCharacters.subtracting(["#"]))
                if let matches = aliases[alias.lowercased()], matches.count == 1 {
                    addressed.insert(matches[0].id)
                    removed.append(start..<end)
                    start = end
                    continue
                }
            }
            if content != start { removed.append(start..<content) }
            if content < end { leading = false }
            start = end
        }
        for range in removed.reversed() { text.removeSubrange(range) }
        return (text, addressed, urgent)
    }
}
