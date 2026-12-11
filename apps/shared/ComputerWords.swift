// My Computers' words for a member's application and connectivity, shared by the Mac app's sheet
// (`apps/macos/Vox/ComputerTrust.swift`) and the phone's (`apps/ios/Vox/Computers`), which show the
// same `ComputerStatus` records (ADR-035 CT-9, CT-15, CT-18; ADR-057 IO-17).

enum ComputerWords {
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
