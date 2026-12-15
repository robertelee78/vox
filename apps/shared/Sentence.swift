// A failure as a person reads it: the core's sentence, shared by the Mac app and the iPhone app
// (apps/shared, compiled into both).

import Foundation

/// A failure as the daemon said it (M-7): the sentence alone, never a type's name, begun with a
/// capital and ended with a full stop (P6).
func sentence(_ error: Error) -> String {
    switch error {
    case let VoxError.Unreachable(reason): return asSentence(reason)
    case let VoxError.ReadInterrupted(reason): return asSentence(reason)
    case let VoxError.Failed(reason): return asSentence(reason)
    case let VoxError.Detached(reason): return asSentence(reason)
    case let VoxError.Unknown(reason): return asSentence(reason)
    case let VoxError.WrongPassphrase(reason): return asSentence(reason)
    case let VoxError.Busy(reason): return asSentence(reason)
    case let VoxError.ActivityChanged(reason): return asSentence(reason)
    default: return asSentence(error.localizedDescription)
    }
}

/// `text` begun with a capital and ended with a full stop, its words otherwise as they came.
func asSentence(_ text: String) -> String {
    var said = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let first = said.first else { return said }
    said = first.uppercased() + said.dropFirst()
    if let last = said.last, !".!?".contains(last) { said += "." }
    return said
}
