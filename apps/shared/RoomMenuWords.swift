// The Room menu as every Vox app says it (ADR-014 M-21; ADR-057 IO-21, H-31): its titles, what
// each action does, said before it is done (ADR-028 E-5), its confirmations and how its outcome is
// said. Shared by the Mac app and the iPhone app (apps/shared, compiled into both), so the phone
// says what the Mac says.

import Foundation

/// The Room menu's titles, as the Mac's menu bar has them (`Commands.swift`).
enum RoomMenuTitle {
    static let copyLink = "Copy Room Link"
    static let markRead = "Mark Room as Read"
    static let pause = "Pause…"
    static let resume = "Resume…"
    static let rename = "Rename…"
    static let retention = "Retention…"
    static let admins = "Admins…"
    static let membership = "Remove or Readmit Member…"
    static let anchors = "Anchors…"
    static let leave = "Leave…"
    static let end = "End for Everyone…"
}

/// How long a room keeps messages, in words.
enum Retention {
    static let choices: [(String, UInt64)] = [
        ("1 day", 86_400), ("7 days", 7 * 86_400), ("30 days", 30 * 86_400),
        ("1 year", 365 * 86_400), ("forever", 0),
    ]

    static func words(_ seconds: UInt64) -> String {
        choices.first { $0.1 == seconds }?.0 ?? "\(seconds) seconds"
    }

    /// What choosing `seconds` does, said before it is set (E-5), with `current` what the room
    /// keeps now, `nil` until it is known: the text, the files it shared and their previews go
    /// together (F-5).
    static func effect(_ seconds: UInt64, current: UInt64?) -> String {
        if current != nil, seconds == current {
            return seconds == 0 ? "This room keeps every message for good. Choose another to change it."
                : "This room keeps messages for \(words(seconds)). Choose another to change it."
        }
        if seconds == 0 {
            return "Every member keeps every message, the files it shared and their previews, for good."
        }
        return "Every member deletes each message, with the files it shared and their previews, "
            + "\(words(seconds)) after it was sent, and older ones at once. What is "
            + "deleted cannot be read or opened again."
    }

    /// What setting `seconds` said once it was set.
    static func set(_ seconds: UInt64) -> String {
        seconds == 0 ? "Messages here are kept for good."
            : "Messages here are kept for \(words(seconds)), then deleted everywhere."
    }

    static let stepMeaning = "A step is one thing an agent did in its Session: a message, a command it ran, or a file it edited."
    static let stepDefault = "By default, steps last for two days or the message lifetime, whichever is shorter."

    /// The Session-step choices: for an admin the room rule, else this node's, which may only be
    /// shorter than the room's cap, its current value among them.
    static func stepChoices(_ value: FfiStepRetention, admin: Bool) -> [(String, UInt64)] {
        var choices = Retention.choices
        if !admin {
            choices = choices.filter {
                $0.1 != value.roomCapSeconds && (value.roomCapSeconds == 0 || ($0.1 > 0 && $0.1 < value.roomCapSeconds))
            }
            choices.insert(("Use room rule (\(words(value.roomCapSeconds)))", value.roomCapSeconds), at: 0)
        }
        let current = stepCurrent(value, admin: admin)
        if !choices.contains(where: { $0.1 == current }) {
            choices.append((words(current), current))
        }
        return choices
    }

    /// The Session-step lifetime the picker opens at: the room's rule for an admin, else this
    /// node's.
    static func stepCurrent(_ value: FfiStepRetention, admin: Bool) -> UInt64 {
        admin ? value.roomSeconds : (value.localSeconds ?? value.roomCapSeconds)
    }

    static func stepPicker(admin: Bool) -> String { admin ? "Room keeps steps" : "This node keeps steps" }

    static func stepStatus(_ value: FfiStepRetention) -> String {
        "Room step rule: \(words(value.roomSeconds)). This node keeps steps for \(words(value.effectiveSeconds)); message retention may shorten this."
    }

    static func stepEffect(admin: Bool) -> String {
        let scope = admin ? "This changes the room rule for every member." : "This changes only this node; it cannot keep steps longer than the room rule."
        return scope + " Older Session steps are deleted at once when the lifetime is shortened. Messages and shared files keep their own retention. Deleted steps cannot be restored."
    }

    static func stepSet(_ seconds: UInt64, admin: Bool) -> String {
        let scope = admin ? "The room's Session step rule is" : "This node's Session step rule is"
        return "\(scope) \(words(seconds)). Message retention still applies."
    }

    /// What a change came to when the node set only this node's own rule, the person being
    /// neither the room's creator nor an admin (`Frame::OwnRetention`), in `vox room retention`'s
    /// words; `kind` is "messages" or "Session steps".
    static func ownSet(_ kind: String, own: UInt64, room: UInt64) -> String {
        let lasting = own == 0 ? "forever" : "for \(words(own))"
        let keeps = own == room
            ? "You follow the room's retention again: this node keeps its \(kind) \(lasting)."
            : "You set your own retention: this node keeps its \(kind) \(lasting)."
        return keeps + " The room's is \(words(room)), and only its creator or an admin changes "
            + "that; nothing changed for anyone else."
    }
}

/// What each Room menu action says (E-5), the Mac's sheets' words.
enum RoomMenuWords {
    static let linkCopied = "Room link copied."
    /// What Mark Room as Read came to: `count` received messages marked read.
    static func markedRead(_ count: UInt64) -> String {
        count == 0 ? "No received messages from other members to mark read in this room."
            : "Room marked as read."
    }
    /// Said wherever a room's link is given out (W-5, R-4).
    static let passphraseApart = "Send the passphrase another way."
    static let renameEffect = "Every member sees the new name, in their sidebar and in every address of the "
        + "room's services. Only the room's creator or an admin may rename it."
    static func renamed(_ name: String, entry: String) -> String {
        "The room is now \(name) for every member. Entry \(entry)."
    }

    static let adminsLead = "An admin may end the room and set its retention."
    static func makeAdmin(_ name: String) -> String {
        "Make \(name) an admin? An admin can end this room for everyone and change its retention."
    }
    static func admin(_ made: Bool) -> String {
        made ? "Made the member an admin." : "Removed the member's admin role."
    }

    static let leaveTitle = "Leave this room?"
    static let leaveEffect = "You leave at once: this node stops reading and posting here, and the room is "
        + "gone from this list. The other members are told as they are reached, and go "
        + "on without you; to come back you need its link and passphrase again."
    static let left = "You left the room."
    static let endTitle = "End this room for everyone?"
    static let endEffect = "Every member's copy of the room is deleted, and no one can post in it again."
    static let endChecking = "Checking whether you are this room's creator or an admin…"
    static let endRefused = "Only this room's creator or an admin can end it for everyone."
    static let ended = "The room is ended for everyone."

    static let pauseTitle = "Pause room agents"
    static let resumeTitle = "Resume room agents"
    static let pauseEffect = "Pause holds this room’s news and wakes, and interrupts the selected nodes’ sessions. Your own input still reaches them."
    static let resumeEffect = "Resume releases held news at each session’s next turn. It does not start an ordinary turn; an urgent addressed message may wake it."
    static let pauseChanged = "The room or node connection changed. Showing last known state; reload targets before another action."

    static let membershipEffect = "Removal affects this room only, not global trust or other rooms. Already readable history remains; information and keys already disclosed cannot be recalled. Readmission does not restore history. A different fingerprint is a different node, even if its name is the same."
    static let membershipSelect = "Select the exact member to remove:"
    static let readmitLead = "Creator only: readmit an exact removed fingerprint. Readmission does not restore history or automatically grant access; ordinary authorization and trust checks still apply."
    static func membershipConfirm(readmit: Bool, room: String) -> String {
        "\(readmit ? "Readmit" : "Remove") this exact fingerprint in \(room)?"
    }
    static func membershipWho(readmit: Bool) -> String {
        readmit
            ? "Only the creator can readmit. Readmission does not restore history; access still requires independent authorization and trust checks."
            : "Only the creator or an authorized admin can remove a non-creator. Prior disclosures cannot be recalled; other rooms and global trust are unchanged."
    }
    static func membershipApplied(readmit: Bool, member: String, room: String, id: String) -> String {
        "\(readmit ? "Readmission" : "Removal") of \(member) in \(room) (\(id)) was applied on this node. Propagation to other nodes is unknown. \(readmit ? "Readmission does not restore history; access still requires ordinary authorization and trust checks." : "Other rooms and global trust are unchanged; prior disclosures cannot be recalled.")"
    }
    static func membershipFailed(readmit: Bool, member: String, room: String, id: String, why: String) -> String {
        "Could not confirm \(readmit ? "readmission" : "removal") of \(member) in \(room) (\(id)): \(why). If the connection failed after sending, the outcome may be unknown."
    }

    /// Identity reach across this machine's sources, as Room Anchors says it of an anchor: `reach`
    /// its reach words (the daemon's for a Mac, the node's own for a phone), nil when none is
    /// observed; `available` false when they could not be read now, `reach` then the last known.
    static func identityReach(_ reach: String?, available: Bool) -> String {
        "Identity reach across this machine's sources: "
            + (available ? (reach ?? "No current observation.") : "unavailable; last known: " + (reach ?? "none"))
    }

    /// "Your services offered here go with it: 2 shared files and ssh." as `vox room leave`
    /// says it; a share's service is named by its hash, which no one reads, so shares are
    /// counted. Nothing when this node offers nothing here.
    static func offered(_ tags: [String]) -> String? {
        if tags.isEmpty { return nil }
        var named: [String] = []
        var files = 0
        for tag in tags {
            if isShareTag(tag) { files += 1 } else { named.append(tag) }
        }
        if files == 1 { named.append("1 shared file") }
        if files > 1 { named.append("\(files) shared files") }
        let list: String
        switch named.count {
        case 1: list = named[0]
        case 2: list = "\(named[0]) and \(named[1])"
        default: list = named.dropLast().joined(separator: ", ") + " and " + named[named.count - 1]
        }
        return "Your services offered here go with it: \(list)."
    }

    /// `file-<16 lowercase hex>-<16 lowercase hex>`, as a share's service is tagged.
    private static func isShareTag(_ tag: String) -> Bool {
        let parts = tag.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "file" else { return false }
        let hex16 = { (s: Substring) -> Bool in
            s.count == 16 && s.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
        }
        return hex16(parts[1]) && hex16(parts[2])
    }

    static let anchorsLead = "Anchors bridge peers that cannot connect directly. Changes apply to this room's members only; direct connections do not need one."
    static let noAnchors = "This room has no anchors."
    static let fromRoom = "From this room's configuration."
    static let anchorsStale = "Room configuration unavailable; showing last known configuration."

    /// The link preview of a room about to be created: the anchors it carries, or none.
    static func linkAnchors(_ anchors: [RoomAnchorEndpoint]) -> String {
        anchors.isEmpty ? "The room link will carry no room anchors."
            : "Room anchors in this link: " + anchors.map {
                $0.fingerprint + "@" + $0.addresses.joined(separator: ", ")
            }.joined(separator: "; ")
    }
}

/// One node's pause or resume as the person asked it, page by page (ADR-033 PA-3, DR-6): what it
/// came to, said as the Mac's Pause sheet says it (`RoomPause.swift`).
struct RoomPauseOutcome {
    var state: RoomPauseState?
    var interrupted: UInt64 = 0
    var unconfirmed: UInt64 = 0
    var incomplete = false
    var finished = false
    var issue = ""
    var phase = "Waiting"

    var words: String {
        var words = phase
        if let state, state.paused {
            words += ". \(interrupted) session interruptions confirmed"
            if unconfirmed > 0 { words += "; \(unconfirmed) not confirmed" }
            if incomplete { words += "; interruption pass incomplete" }
        }
        if !issue.isEmpty { words += ". First interruption issue: \(issue)" }
        return words
    }

    /// Take one page of `pausing` (else resuming): whether the change is done.
    mutating func take(_ page: RoomPausePage, pausing: Bool) -> Bool {
        switch page.delivery {
        case .confirmed:
            state = page.state
            interrupted += UInt64(page.interrupted)
            unconfirmed += UInt64(page.unconfirmed)
            if issue.isEmpty { issue = page.interruptionError ?? page.said }
            incomplete = incomplete || page.interruptionError != nil
            phase = pausing ? "Pause saved" : "Resumed; held news will arrive at the next turn"
            if page.next == nil { finished = true }
            return finished
        case .refused, .notSent, .unknown:
            let label: String
            switch page.delivery {
            case .refused: label = "Refused"
            case .notSent: label = "Not sent"
            default: label = "Outcome unknown"
            }
            incomplete = state != nil
            finished = true
            phase = "\(state == nil ? "" : "Pause was saved; continuation ")\(label): \(page.said)"
            return true
        }
    }

    /// The change ended in `error`: its outcome is unknown.
    mutating func failed(_ error: Error) {
        incomplete = state != nil
        finished = true
        phase = "\(state == nil ? "" : "Pause was saved; continuation ")Outcome unknown: \(sentence(error))"
    }
}

extension RoomPauseState {
    /// The saved pause state, as the Pause sheet says it: `by` names the node that set it; `stale`
    /// when it is the last known one.
    func words(by: String, stale: Bool) -> String {
        var words: String
        if atMillis == 0 {
            words = "No pause recorded"
        } else {
            let when = Date(timeIntervalSince1970: Double(atMillis) / 1000)
                .formatted(date: .abbreviated, time: .shortened)
            words = "\(paused ? "Paused" : "Resumed") by \(by) at \(when)"
        }
        return stale ? "Last known: \(words)" : words
    }
}
