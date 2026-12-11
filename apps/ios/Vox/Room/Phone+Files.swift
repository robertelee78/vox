// A room's files on the phone (ADR-057 H-29, IO-20; ADR-028 §5, F-1–F-11; S26): share a file or
// image the person picked, and pull and open one a member shared. The node does the work (H-28):
// it hashes and serves a share, and keeps a pull only once its size and SHA-256 match the
// announcement, in its own files directory. The node stays `Phone`'s: these only ask it.
//
// Where the bytes are, and how they are kept (IO-13):
// - What the node pulled is in its files directory, inside the profile directory
//   (`<profile>/nodes/default/files/<room>/`).
// - What the person shares is first copied into the profile directory (`<profile>/sharing/`),
//   because the node reads a share again from its path each time it serves it, and a picked file's
//   access ends with the picker. It stays there while the node may serve it again when it next
//   opens; Erase deletes it with the node.
// Both are in the profile directory `VoxNodeProfile.prepare` made: of the Complete data-protection
// class, which what is created in it inherits, so nothing of either can be read while the phone is
// locked, and kept out of device backups. Nothing is written anywhere else unless the person asks,
// with Save a Copy….

import Foundation

extension Phone {
    /// Where a picked file is copied to be shared: inside the profile directory.
    private var sharing: URL { dataDir.appendingPathComponent("sharing", isDirectory: true) }

    /// Share the file or folder at `picked` in `room`, as this node, addressed like a message:
    /// `to` members (whole fingerprints; none addresses the room), a `note`, `urgent`, in reply to
    /// `re` (in its thread) when it is not empty. A copy is
    /// made inside the profile directory first and that copy is served, only while Vox is open
    /// (IO-20). `scoped`: the picker's URL, whose access is asked for while it is copied.
    func share(_ picked: URL, scoped: Bool, in room: String, re: String, to: [String], note: String,
               urgent: Bool) async throws {
        let node = try open
        let copy = try keep(name: picked.lastPathComponent) { into in
            let asked = scoped && picked.startAccessingSecurityScopedResource()
            defer { if asked { picked.stopAccessingSecurityScopedResource() } }
            try FileManager.default.copyItem(at: picked, to: into)
        }
        try await share(copy, node: node, in: room, re: re, to: to, note: note, urgent: urgent)
    }

    /// Share `data`, a picked photo, under `name` in `room`, as a picked file is shared.
    func share(_ data: Data, named name: String, in room: String, re: String, to: [String], note: String,
               urgent: Bool) async throws {
        let node = try open
        let copy = try keep(name: name) { into in try data.write(to: into) }
        try await share(copy, node: node, in: room, re: re, to: to, note: note, urgent: urgent)
    }

    private func share(_ copy: URL, node: VoxNode, in room: String, re: String, to: [String], note: String,
                       urgent: Bool) async throws {
        do {
            _ = try await node.share(room: room, path: copy.path, to: to, note: note, re: re,
                                     urgent: urgent, count: 0, forSecs: 0)
        } catch {
            // Not shared: its copy is not kept.
            try? FileManager.default.removeItem(at: copy.deletingLastPathComponent())
            throw error
        }
        heard(room)
    }

    /// A new directory of its own under `sharing`, and `write` making `name` in it: its URL.
    private func keep(name: String, _ write: (URL) throws -> Void) throws -> URL {
        let dir = sharing.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let into = dir.appendingPathComponent(name.isEmpty ? "file" : name)
        do {
            try write(into)
        } catch {
            try? FileManager.default.removeItem(at: dir)
            throw error
        }
        return into
    }

    /// Where `room`'s file offers stand on this node: the verified copies it holds, by the
    /// announcement's id, and the pulls not done.
    func pulls(_ room: String) async throws -> (pulled: [String: String], pulling: [String: PullState]) {
        let node = try open
        let pulled = try await node.pulled(room: room)
        let states = try await node.pullStates(room: room)
        return (Dictionary(pulled.map { ($0.entry, $0.path) }, uniquingKeysWith: { _, last in last }),
                Dictionary(states.map { ($0.entry, $0.state) }, uniquingKeysWith: { _, last in last }))
    }

    /// Pull the file the message `entry` of `room` offers, now (the card's Download): where the
    /// verified copy is.
    func download(_ room: String, entry: String) async throws -> String {
        try await open.get(room: room, entry: entry)
    }
}
