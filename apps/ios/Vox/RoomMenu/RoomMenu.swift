// The Room menu (S21; ADR-057 IO-21, H-31; ADR-014 M-21): the Mac's Room menu on the room's ⋯
// button, with the Mac's titles in the Mac's order (`Commands.swift`, shared as `RoomMenuTitle`),
// and the room's title opening Room details (S8). Each action keeps the Mac's authority and
// confirmation: the sheet it opens says what it does before it is done, and the node answers or
// refuses it in its own words.
//
// Mark Room as Read is in it, as in the Mac's (S21). New Room… and Join Room… are on Rooms' +
// (S4). The Mac's family LAN items are absent (ADR-057 IO-20); its items that act on what is on
// the screen (Reply in Thread, Send Urgent, Approve and Reject Request) are controls in place.

import SwiftUI
import UIKit

/// A sheet the Room menu opens.
enum RoomSheet: String, Identifiable {
    case pause, resume, rename, retention, admins, membership, anchors, leave, end
    var id: String { rawValue }
}

extension View {
    /// The room `room`'s title and ⋯ Room menu, in its navigation bar.
    func roomMenu(phone: Phone, room: String, name: String, path: Binding<[Screen]>) -> some View {
        modifier(RoomMenu(phone: phone, room: room, name: name, path: path))
    }
}

private struct RoomMenu: ViewModifier {
    @ObservedObject var phone: Phone
    let room: String
    let name: String
    @Binding var path: [Screen]
    @State private var sheet: RoomSheet?
    /// What the last action came to, in words, over the room until the next.
    @State private var said: Said?

    private struct Said: Equatable {
        let words: String
        let refused: Bool
    }

    func body(content: Content) -> some View {
        content
            .safeAreaInset(edge: .top) {
                if let said {
                    Button { self.said = nil } label: {
                        StateMark(kind: said.refused ? .danger : .plain, words: said.words)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(.plain)
                    .padding(Space.s12)
                    .raisedSurface()
                    .accessibilityIdentifier("room-menu-said")
                }
            }
            .toolbar {
                ToolbarItem(placement: .principal) {
                    Button { path.append(.roomDetails(room)) } label: {
                        Text(name).fontWeight(.semibold)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Room details: \(name)")
                    .accessibilityIdentifier("room-title")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button("Room Details") { path.append(.roomDetails(room)) }
                            .accessibilityIdentifier("menu-details")
                        Button(RoomMenuTitle.copyLink) { copyLink() }
                            .accessibilityIdentifier("menu-copy-link")
                        Button(RoomMenuTitle.markRead) { markRead() }
                            .accessibilityIdentifier("menu-mark-read")
                        item(.pause, RoomMenuTitle.pause)
                        item(.resume, RoomMenuTitle.resume)
                        item(.rename, RoomMenuTitle.rename)
                        item(.retention, RoomMenuTitle.retention)
                        item(.admins, RoomMenuTitle.admins)
                        item(.membership, RoomMenuTitle.membership)
                        item(.anchors, RoomMenuTitle.anchors)
                        item(.leave, RoomMenuTitle.leave)
                        item(.end, RoomMenuTitle.end)
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                    .accessibilityLabel("Room menu")
                    .accessibilityIdentifier("room-menu")
                    .disabled(phone.phase != .open)
                }
            }
            // What an action came to under the stopped node is not kept.
            .onChange(of: phone.generation) { said = nil }
            .sheet(item: $sheet) { which in
                Group {
                    switch which {
                    case .pause, .resume:
                        Pause(phone: phone, room: room, pausing: which == .pause)
                    case .rename:
                        Rename(phone: phone, room: room, current: name, said: say)
                    case .retention:
                        RetentionSheet(phone: phone, room: room)
                    case .admins:
                        Admins(phone: phone, room: room)
                    case .membership:
                        Membership(phone: phone, room: room, name: name)
                    case .anchors:
                        Anchors(phone: phone, room: room)
                    case .leave:
                        Leave(phone: phone, room: room, name: name) { leftRoom() }
                    case .end:
                        End(phone: phone, room: room, name: name) { leftRoom() }
                    }
                }
                .presentationDetents([.large])
            }
    }

    private func item(_ which: RoomSheet, _ title: String) -> some View {
        Button(title) {
            said = nil
            sheet = which
        }
        .accessibilityIdentifier("menu-\(which.rawValue)")
    }

    private func say(_ words: String) {
        said = Said(words: words, refused: false)
    }

    /// The room was left or ended, and its sheet said so: it is gone from this phone, so the person
    /// is back at Rooms.
    private func leftRoom() {
        sheet = nil
        path.removeAll { $0 == .room(room) || $0 == .roomDetails(room) }
    }

    /// Mark Room as Read (the Mac's Room menu; ADR-028 R-8a), said as the Mac says it.
    private func markRead() {
        said = nil
        let generation = phone.generation
        Task {
            do {
                let words = try await phone.markRoomReadSaying(room)
                guard phone.generation == generation else { return }
                said = Said(words: words, refused: false)
            } catch {
                guard phone.generation == generation else { return }
                said = Said(words: sentence(error), refused: true)
            }
        }
    }

    /// Copy Room Link (M-21, W-5): the link on the pasteboard, and said so.
    private func copyLink() {
        said = nil
        let generation = phone.generation
        Task {
            do {
                let link = try await phone.acting.link(room: room)
                // The node stopped or opened again meanwhile: its routes may have changed.
                guard phone.generation == generation else { return }
                UIPasteboard.general.string = link.url
                said = Said(words: [RoomMenuWords.linkCopied, link.note, RoomMenuWords.passphraseApart]
                    .filter { !$0.isEmpty }.joined(separator: " "), refused: false)
            } catch {
                guard phone.generation == generation else { return }
                said = Said(words: sentence(error), refused: true)
            }
        }
    }
}
