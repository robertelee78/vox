// My Computers' words for a member's application and connectivity, shared by the Mac app's sheet
// (`apps/macos/Vox/ComputerTrust.swift`) and the phone's (`apps/ios/Vox/Computers`), which show the
// same `ComputerStatus` records (ADR-035 CT-9, CT-15, CT-18; ADR-057 IO-17).

enum ComputerWords {
    static let removalReadmitWarning = "Only the room creator can readmit an evicted member."
    static let removalRejoinWarning = "This computer cannot be added back to this group. To put it in a group with any remaining computer again, both must leave and retire this group, then pair into a new group; computers that stay here will no longer share computer trust with them."

    /// The consequence for one reviewed room, without trailing punctuation.
    static func removalConsequence(_ row: ComputerRemovalRoom, keepRooms: Bool) -> String {
        if keepRooms { return "keep membership" }
        guard let command = row.commandNode else {
            return "check membership and authority when this room opens"
        }
        return command == row.localNode
            ? "evict through vox room remove-member"
            : "ask the creator or an admin to remove this member"
    }

    /// Whether `application`'s member has applied the group's current policy, as last known when
    /// the status could not be read again (`reachable` false).
    static func application(_ application: ComputerApplication, state: String,
                            reachable: Bool) -> String {
        var states: [String] = []
        if state == "quarantined" { states.append("Trust suspended") }
        let confirmation = application.confirmed ? "Application confirmed" : "Awaiting application confirmation"
        states.append(reachable ? confirmation : "Last known: \(confirmation.lowercased())")
        if application.convergenceState == "repaired-late" {
            states.append("Repaired late")
        } else if application.convergenceState == "expired" {
            states.append("Expired before convergence")
        } else if application.convergenceState == "replaced" {
            states.append("Expired revision replaced")
        }
        return states.joined(separator: "; ")
    }

    /// What is known of reaching `application`'s member: never a claim that it is reachable now.
    static func connectivity(_ application: ComputerApplication, thisComputer: String) -> String {
        application.computer.fingerprint == thisComputer
            ? "Connectivity: this computer"
            : application.exchangeInFlight
            ? "Connectivity: exchange in progress; current reachability unknown"
            : application.exchangeFailures > 0
            ? "Connectivity: last exchange failed; current reachability unknown"
            : "Connectivity: current reachability unknown"
    }
}
