// The iOS app's half of ADR-057 IO-13: what the embedded node's profile needs from the platform,
// which Rust's standard library cannot set. `scripts/build-xcframework.sh` ships it beside the
// generated bindings (`swift/`), so an app that compiles the bindings compiles this too, and
// starts its node with `VoxNodeProfile.start` rather than `VoxNode.start`.
//
// - The profile directory holds the identity vault and the room stores. It is kept out of device
//   backups (ADR-028 K-8: no identity backup; a restored install has no identity and makes a new
//   node) and given the Complete data-protection class, which every file and directory the node
//   creates in it inherits: readable only while the device is unlocked.
// - The remembered identity passphrase is a Keychain item readable only while the device is
//   unlocked and never moved to another device (`WhenUnlockedThisDeviceOnly`), so device unlock
//   alone opens the identity. It is read only here, to start the node, and never handed out: a
//   keyring change (`trust`, `untrust`) takes a passphrase the person enters for it (ADR-028
//   K-12, K-13; ADR-057 IO-13).
// - When the phone locks or the app leaves the foreground the app calls `VoxNode.stop()`; after
//   unlock and foreground return it calls `VoxNodeProfile.start` again. The rooms open at the
//   stop open again with no passphrase asked (ADR-010 AR-25); a room closed on purpose does not.

import Foundation
import Security

public enum VoxNodeProfileError: Error {
    /// The data-protection class could not be set on the profile directory.
    case protection(path: String, errno: Int32)
    /// The Keychain refused; `errSecInteractionNotAllowed` (-25308) while the device is locked.
    case keychain(OSStatus)
    /// No identity passphrase is remembered: setup has not run on this install.
    case notRemembered
}

public enum VoxNodeProfile {
    /// `FileProtectionType.complete`'s class (PROTECTION_CLASS_A).
    static let complete: Int32 = 1

    /// The remembered identity passphrase's Keychain item.
    static let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "vox",
        kSecAttrAccount as String: "identity passphrase",
    ]

    /// Start the node on `dataDir` with the remembered identity passphrase, after preparing the
    /// directory. Creates the identity on first use, and the phone's computer named
    /// `computerName` (the device's name) when it has none (ADR-057 IO-17).
    public static func start(dataDir: URL, computerName: String, listen: String) async throws -> VoxNode {
        try prepare(dataDir)
        let passphrase = try rememberedIdentityPassphrase()
        defer { passphrase.wipe() }
        return try await VoxNode.start(dataDir: dataDir.path, computerName: computerName,
                                       passphrase: passphrase, listen: listen)
    }

    /// Make `dir` the node's profile directory: kept out of device backups, and of the Complete
    /// data-protection class, which what the node creates in it inherits. The class is set on the
    /// directory with `F_SETPROTECTIONCLASS`, not `FileManager`'s `.protectionKey`: the simulator
    /// ignores the latter, so what a proof reads back there would not be what a device holds.
    /// While the device is locked nothing can be made in it (`EPERM`), so the node's store cannot
    /// open and `start` fails: the app starts the node only after unlock. The simulator takes the
    /// class from the Mac's keybag, so with the Mac locked a simulated start fails the same way.
    public static func prepare(_ dir: URL) throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fd = open(dir.path, O_RDONLY | O_DIRECTORY)
        guard fd >= 0 else { throw VoxNodeProfileError.protection(path: dir.path, errno: errno) }
        defer { close(fd) }
        guard fcntl(fd, F_SETPROTECTIONCLASS, complete) == 0 else {
            throw VoxNodeProfileError.protection(path: dir.path, errno: errno)
        }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var url = dir
        try url.setResourceValues(values)
    }

    /// Remember the identity passphrase the person chose at setup (empty for none), replacing any
    /// remembered before.
    public static func remember(identityPassphrase: Data) throws {
        SecItemDelete(item as CFDictionary)
        var add = item
        add[kSecValueData as String] = identityPassphrase
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw VoxNodeProfileError.keychain(status) }
    }

    /// Erase the phone's node (ADR-057 IO-24): delete the profile directory, and with it the
    /// identity, the keyring and every room the node held, left or still hidden for its departure
    /// (no RL-8.1a copy is kept), then the remembered identity passphrase. Call it once
    /// `VoxNode.stop` has returned. With no identity backup (ADR-028 K-8), a node made afterwards
    /// is a new node.
    public static func erase(dataDir: URL) throws {
        if FileManager.default.fileExists(atPath: dataDir.path) {
            try FileManager.default.removeItem(at: dataDir)
        }
        let status = SecItemDelete(item as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VoxNodeProfileError.keychain(status)
        }
    }

    /// The remembered identity passphrase, as a handle Rust wipes. Private: it starts the node and
    /// nothing else, so it can never stand for the passphrase a keyring change asks the person for.
    private static func rememberedIdentityPassphrase() throws -> Passphrase {
        var query = item
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &found)
        guard status != errSecItemNotFound else { throw VoxNodeProfileError.notRemembered }
        guard status == errSecSuccess, let bytes = found as? Data else {
            throw VoxNodeProfileError.keychain(status)
        }
        return try Passphrase(bytes: bytes)
    }
}
