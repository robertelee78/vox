// What a room's timeline and a thread both do with what they show (ADR-028 RR-1, R-6; ADR-057
// IO-25 ruling 3): the messages a person sees are marked read, by the Mac's rule (`ReadRule`,
// apps/shared), and are judged again whenever the rows, their content or the screen change.

import SwiftUI

/// Each shown row's frame in the visible timeline (`timeline` coordinate space).
struct RowFrames: PreferenceKey {
    static var defaultValue: [String: CGRect] = [:]
    static func reduce(value: inout [String: CGRect], nextValue: () -> [String: CGRect]) {
        value.merge(nextValue()) { _, new in new }
    }
}

extension View {
    /// This row, message `id`, is measured for what is seen.
    func timelineRow(_ id: String) -> some View {
        background(GeometryReader { g in
            Color.clear.preference(key: RowFrames.self, value: [id: g.frame(in: .named("timeline"))])
        })
    }

    /// The timeline whose rows are `rows`: those seen are marked read in `room`.
    func marksSeen(phone: Phone, room: String, rows: [RoomMessage]) -> some View {
        modifier(MarksSeen(phone: phone, room: room, rows: rows))
    }
}

/// Marks the rows a person sees read, once each while the node is open on the screen; judged
/// again on a change of the rows' frames, of the visible size, of the rows (an owed body arriving
/// in the same place), and of the node opening.
struct MarksSeen: ViewModifier {
    @ObservedObject var phone: Phone
    let room: String
    let rows: [RoomMessage]
    @State private var frames: [String: CGRect] = [:]
    @State private var viewport: CGSize = .zero
    /// The messages already told to the node as read, under the node's current generation.
    @State private var marked: Set<String> = []

    /// What makes a row markable: its id and whether its body is still owed.
    private var eligibility: [String] { rows.map { "\($0.id)\($0.owed ? "-owed" : "")" } }

    func body(content: Content) -> some View {
        content
            .coordinateSpace(.named("timeline"))
            .onPreferenceChange(RowFrames.self) { frames = $0 }
            .onGeometryChange(for: CGSize.self) { $0.size } action: { viewport = $0 }
            .onChange(of: frames) { mark() }
            .onChange(of: viewport) { mark() }
            .onChange(of: eligibility) { mark() }
            .onChange(of: phone.generation) {
                marked = []
                mark()
            }
    }

    private func mark() {
        guard phone.phase == .open, viewport != .zero else { return }
        let seen = ReadRule.seen(frames, in: CGRect(origin: .zero, size: viewport))
        let ids = rows.filter {
            seen.contains($0.id) && ReadRule.marks($0, me: phone.fingerprint) && !marked.contains($0.id)
        }.map(\.id)
        guard !ids.isEmpty else { return }
        marked.formUnion(ids)
        let generation = phone.generation
        Task {
            do {
                try await phone.markRead(room, ids)
            } catch {
                // Not marked: seen again under the same node, they are told again.
                if generation == phone.generation { marked.subtract(ids) }
            }
        }
    }
}
