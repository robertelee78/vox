// A room's files on the phone (ADR-057 H-29, IO-20; ADR-028 §5, F-1–F-11; S26): share a file or
// image the person picked, and pull and open one a member shared. The node does the work (H-28):
// it hashes and serves a share, and keeps a pull only once its size and SHA-256 match the
// announcement, in its own files directory. The node stays `Phone`'s: these only ask it.
//
// Where the bytes are, and how they are kept (IO-13):
// - What the node pulled is in its files directory, inside the profile directory
//   (`<profile>/nodes/<node>/files/<room>/`).
// - What the person shares is first copied into the profile directory (`<profile>/sharing/`),
//   because the node reads a share again from its path each time it serves it, and a picked file's
//   access ends with the picker. The copy is written byte by byte into files made afresh, never
//   copied with its metadata, so each takes the profile directory's protection class, not the
//   picked file's. It is kept while the node may serve it: the next time the node opens, a copy
//   no share record of the node names any more (the share ended, expired, or its room is gone) is
//   deleted (`reclaim`); Erase deletes every copy with the node.
// Both are in the profile directory `VoxNodeProfile.prepare` made: of the Complete data-protection
// class, which what is created in it inherits, so nothing of either can be read while the phone is
// locked, and kept out of device backups. Nothing is written anywhere else unless the person asks,
// with Save a Copy….

import Foundation

extension Phone {
    /// Where a picked file is copied to be shared: inside the profile directory.
    nonisolated static func sharing(in dataDir: URL) -> URL {
        dataDir.appendingPathComponent("sharing", isDirectory: true)
    }

    /// Share the file or folder at `picked` in `room`, as this node, addressed like a message:
    /// `to` members (whole fingerprints; none addresses the room), a `note`, `urgent`, in reply to
    /// `re` (in its thread) when it is not empty. A copy is made inside the profile directory first,
    /// away from the screen's work, and that copy is served, only while Vox is open (IO-20).
    /// `scoped`: the picker's URL, whose access is asked for while it is copied. A copy that
    /// finishes after the node stopped, or after the calling task was cancelled, is deleted and not
    /// shared; cancelling the calling task also stops the copy.
    func share(_ picked: URL, scoped: Bool, in room: String, re: String, to: [String], note: String,
               urgent: Bool) async throws {
        let node = try open
        let generation = self.generation
        let copy = try await Self.copy(picked, scoped: scoped, into: Self.sharing(in: dataDir))
        try await share(copy, node: node, generation: generation, in: room, re: re, to: to,
                        note: note, urgent: urgent)
    }

    /// Share `data`, a picked photo, under `name` in `room`, as a picked file is shared.
    func share(_ data: Data, named name: String, in room: String, re: String, to: [String], note: String,
               urgent: Bool) async throws {
        let node = try open
        let generation = self.generation
        let copy = try await Self.write(data, named: name, into: Self.sharing(in: dataDir))
        try await share(copy, node: node, generation: generation, in: room, re: re, to: to,
                        note: note, urgent: urgent)
    }

    private func share(_ copy: URL, node: VoxNode, generation: Int, in room: String, re: String,
                       to: [String], note: String, urgent: Bool) async throws {
        do {
            // Cancelled, or copied while the node stopped: not shared from a later open. Checked
            // last before the node's call, which cancelling cannot stop.
            try Task.checkCancellation()
            guard generation == self.generation else { throw CancellationError() }
            _ = try await node.share(room: room, path: copy.path, to: to, note: note, re: re,
                                     urgent: urgent, count: 0, forSecs: 0)
        } catch {
            // Not shared: its copy is not kept.
            try? FileManager.default.removeItem(at: copy.deletingLastPathComponent())
            throw error
        }
        heard(room)
    }

    /// Copy `picked` (a file, or a folder and the files and folders in it; links are left out)
    /// into a new directory of its own under `sharing`: the copy's URL. Refused when the volume
    /// has less free space than it holds.
    nonisolated private static func copy(_ picked: URL, scoped: Bool, into sharing: URL) async throws -> URL {
        let asked = scoped && picked.startAccessingSecurityScopedResource()
        defer { if asked { picked.stopAccessingSecurityScopedResource() } }
        let name = picked.lastPathComponent
        let keys: [URLResourceKey] = [.isDirectoryKey, .isRegularFileKey, .fileSizeKey]
        let folder = try picked.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true
        var files: [(from: URL, path: [String], size: Int)] = []
        var folders: [[String]] = []
        if folder {
            guard let walk = FileManager.default.enumerator(at: picked, includingPropertiesForKeys: keys)
            else { throw VoxError.Failed(reason: "\(name) cannot be read") }
            let base = picked.standardizedFileURL.pathComponents.count
            while let item = walk.nextObject() as? URL {
                try Task.checkCancellation()
                let values = try item.resourceValues(forKeys: Set(keys))
                let path = Array(item.standardizedFileURL.pathComponents.dropFirst(base))
                if values.isDirectory == true {
                    folders.append(path)
                } else if values.isRegularFile == true {
                    files.append((item, path, values.fileSize ?? 0))
                }
            }
        } else {
            files.append((picked, [], try picked.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0))
        }
        try roomFor(files.reduce(0) { $0 + $1.size }, sharing: sharing, name: name)
        return try keep(name: name, in: sharing) { into in
            if folder {
                try FileManager.default.createDirectory(at: into, withIntermediateDirectories: false)
                for path in folders {
                    let dir = path.reduce(into) { $0.appendingPathComponent($1) }
                    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                }
            }
            for file in files {
                try stream(file.from, to: file.path.reduce(into) { $0.appendingPathComponent($1) })
            }
        }
    }

    /// Write `data` as `name` into a new directory of its own under `sharing`: its URL.
    nonisolated private static func write(_ data: Data, named name: String, into sharing: URL) async throws -> URL {
        try roomFor(data.count, sharing: sharing, name: name)
        return try keep(name: name, in: sharing) { into in
            guard FileManager.default.createFile(atPath: into.path, contents: data) else {
                throw VoxError.Failed(reason: "\(name) could not be written")
            }
        }
    }

    /// Refuse to copy `size` bytes when the volume holding the profile has less free than that.
    nonisolated private static func roomFor(_ size: Int, sharing: URL, name: String) throws {
        let volume = sharing.deletingLastPathComponent()
        let free = try volume.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
            .volumeAvailableCapacityForImportantUsage ?? 0
        guard Int64(size) <= free else {
            let said = { ByteCountFormatter.string(fromByteCount: $0, countStyle: .file) }
            throw VoxError.Failed(reason: "\(name) is not shared: this iPhone has \(said(free)) free, "
                + "and sharing it needs a copy of \(said(Int64(size)))")
        }
    }

    /// Copy the bytes of `from` into a file made afresh at `to`, a mebibyte at a time, stopping
    /// when the calling task is cancelled.
    nonisolated private static func stream(_ from: URL, to: URL) throws {
        guard FileManager.default.createFile(atPath: to.path, contents: nil) else {
            throw VoxError.Failed(reason: "\(to.lastPathComponent) could not be written")
        }
        let reader = try FileHandle(forReadingFrom: from)
        defer { try? reader.close() }
        let writer = try FileHandle(forWritingTo: to)
        defer { try? writer.close() }
        while let chunk = try reader.read(upToCount: 1 << 20), !chunk.isEmpty {
            try Task.checkCancellation()
            try writer.write(contentsOf: chunk)
        }
    }

    /// A new directory of its own under `sharing`, and `write` making `name` in it: its URL.
    /// Nothing of it is left when `write` fails or is cancelled.
    nonisolated private static func keep(name: String, in sharing: URL,
                                         _ write: (URL) throws -> Void) throws -> URL {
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

    /// Delete the copies under `<dataDir>/sharing` that no share record of the node names: their
    /// shares ended. Called before the node opens, when its records (`nodes/<node>/shares/*.json`,
    /// each naming the path it serves) say every share it is to serve again. Only records all read
    /// may say a copy is not named: a directory or record that cannot be read, or a record that
    /// names no path, leaves every copy as it is.
    nonisolated static func reclaim(_ dataDir: URL) async {
        let fm = FileManager.default
        // What `dir` holds: nothing when it does not exist; nil when it cannot be read.
        func listing(_ dir: URL) -> [URL]? {
            do {
                return try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            } catch CocoaError.fileReadNoSuchFile {
                return []
            } catch {
                return nil
            }
        }
        guard let copies = listing(sharing(in: dataDir)), !copies.isEmpty,
              let nodes = listing(dataDir.appendingPathComponent("nodes")) else { return }
        var served: [String] = []
        for node in nodes {
            guard let records = listing(node.appendingPathComponent("shares")) else { return }
            for record in records where record.pathExtension == "json" {
                guard let data = try? Data(contentsOf: record),
                      let fields = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let path = fields["served"] as? String else { return }
                served.append(path)
            }
        }
        for copy in copies where !served.contains(where: { $0.contains("/sharing/\(copy.lastPathComponent)/") }) {
            try? fm.removeItem(at: copy)
        }
    }

    /// Where the displayed file offers `entries` of `room` stand on this node: the verified copies
    /// it holds, by the announcement's id, and the pulls not done. Read 64 at a time, as the node
    /// answers them.
    func pulls(_ room: String, of entries: [String]) async throws
        -> (pulled: [String: String], pulling: [String: PullState]) {
        let node = try open
        var pulled: [String: String] = [:]
        var pulling: [String: PullState] = [:]
        for start in stride(from: 0, to: entries.count, by: 64) {
            let batch = Array(entries[start..<min(start + 64, entries.count)])
            for copy in try await node.pulledFor(room: room, entries: batch) { pulled[copy.entry] = copy.path }
            for state in try await node.pullStatesFor(room: room, entries: batch) { pulling[state.entry] = state.state }
        }
        return (pulled, pulling)
    }

    /// Pull the file the message `entry` of `room` offers, now (the card's Download): where the
    /// verified copy is.
    func download(_ room: String, entry: String) async throws -> String {
        try await open.get(room: room, entry: entry)
    }
}
