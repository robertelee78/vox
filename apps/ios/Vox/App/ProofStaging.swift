// Proof staging, compiled only into a proof build: `crates/vox-tui/tests/ffi_swift_proof.rs`
// builds the app with SWIFT_ACTIVE_COMPILATION_CONDITIONS=VOX_PROOF and its own bundle id
// (us.vox.app.proof). Any other build compiles none of this and reads no environment (ADR-018:
// no test knob in what a person installs).
//
// The Erase leg of H-6's journey needs the phone to be a member of a room before the join screen
// (S5, H-7) exists. This joins it through the owner's own node, as that screen is to call it,
// from a link and passphrase the proof gives at launch: the staging, not the product step.

#if VOX_PROOF
import Foundation

extension Phone {
    /// Join the room VOX_PROOF_JOIN names ("<link>\n<passphrase>"), once per launch, after the
    /// node opened.
    func stageProofJoin() {
        guard !Self.staged, let asked = ProcessInfo.processInfo.environment["VOX_PROOF_JOIN"],
              let node else { return }
        Self.staged = true
        let parts = asked.split(separator: "\n", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return }
        Task {
            do {
                let passphrase = try Passphrase(bytes: Data(parts[1].utf8))
                defer { passphrase.wipe() }
                _ = try await node.joinRoom(link: parts[0], passphrase: passphrase)
            } catch {
                refusal = sentence(error)
            }
            refresh()
        }
    }

    private static var staged = false
}
#endif
