// What came of driving a Session (ADR-029 DR-6, D13), in the words `vox room session` and the TUI
// say it in: the Mac's Session composer and requests and the iPhone's Session screen say the same.

import Foundation

/// What came of driving a Session: taken, refused (not delivered or not sent), or not known
/// (no answer: it may or may not have arrived), with what to say of it (D13).
enum DriveResult {
    case taken(String)
    case refused(String)
    case unknown(String)
    case queued(String, String)
    case unconfirmed(String, String)

    var said: String {
        switch self {
        case let .taken(s), let .refused(s), let .unknown(s), let .queued(s, _), let .unconfirmed(s, _): return s
        }
    }
}

extension DriveResult {
    /// What the session's node answered a drive to the Session labelled `label`, or why no answer
    /// is known.
    static func of(_ answer: DriveAnswer, to label: String) -> DriveResult {
        switch answer.delivery {
        case .answered:
            if case .some(.queued) = answer.phase {
                return .queued("\(label): \(answer.said)", answer.operation)
            }
            return answer.ok ? .taken("\(label): \(answer.said)")
                : .refused("not delivered to \(label): \(answer.said)")
        case .unreachable:
            // A file the node could not serve says "not sent: …" already.
            let why = answer.said.hasPrefix("not sent: ") ? String(answer.said.dropFirst(10)) : answer.said
            return .refused("not sent to \(label): \(why)")
        case .noAnswer:
            if case .some(.unconfirmed) = answer.phase {
                return .unconfirmed("no answer from \(label): delivery is unconfirmed", answer.operation)
            }
            return .unknown("no answer from \(label): it may or may not have been delivered")
        }
    }

    /// A drive that failed before any answer: refused in the node's sentence, or, when its answer
    /// was not read, not known.
    static func of(_ error: Error) -> DriveResult {
        if case VoxError.Unknown(_) = error { return .unknown(sentence(error)) }
        if case VoxError.ReadInterrupted(_) = error { return .unknown(sentence(error)) }
        return .refused(sentence(error))
    }

    /// Whether the session's node took it.
    var taken: Bool {
        if case .taken = self { return true }
        return false
    }
}
