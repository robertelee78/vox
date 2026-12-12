// Scan a QR code (S28; ADR-057 IO-23, H-33): the one scanner, for a room link (Join, S5), a
// fingerprint (Compare, S9) and, with H-37, a computer's pairing code (Add Computer). It reads the
// camera through AVFoundation's QR metadata output and hands what it read, a plain string, to the
// screen that opened it, which puts it where a paste goes: a scan opens, joins and trusts nothing.
//
// - What a code holds is untrusted: it is trimmed, refused when longer than any QR code can hold
//   (`most`: version 40 at error correction L), and read by the parser that screen's entry is
//   read with (`ScanKind.accepts`). A code that is not what was asked is said, and the scanner
//   stays open.
// - The camera is asked for on the first scan, iOS showing the Info.plist's
//   NSCameraUsageDescription, and asked again whenever Vox returns to the screen while it is off
//   (the person may have turned it on in Settings). When it is off for Vox, that is said with Open
//   Settings; when it is off, interrupted (a call, another app) or there is no camera (the
//   simulator has none), a field to paste or type into goes through the same `read` as a code
//   the camera saw.
// - Each capture run hands its codes to `read` only while it is the current run: stopping it, the
//   scanner going away, Vox leaving the screen or the node's generation moving end it, and a code
//   it had already queued is dropped.
// - IO-13: while Vox is not the active app or the node is not open, no capture runs and the
//   camera's picture is not drawn. The whole sheet, field included, is to be covered by H-15's
//   window-level privacy cover (S3), so this screen draws no cover of its own; the field is
//   cleared when the node's generation moves.

import AVFoundation
import Combine
import SwiftUI

/// What a scan is for: its title, what is said of a code that is something else, and the reader
/// of what it holds.
enum ScanKind {
    /// A room link, for Join (S5). Never a passphrase (IO-13).
    case roomLink
    /// A node's fingerprint, for Compare (S9).
    case fingerprint
    /// A computer's pairing code, for Add Computer (H-37): `ComputersModel.review(code:)` reads
    /// it, as it reads a pasted one, so H-37 opens this with
    /// `Scanner(phone: phone, kind: .pairingCode) { code = $0; computers.review(code: $0) }`.
    case pairingCode

    var title: String { "Scan a \(noun)" }

    var noun: String {
        switch self {
        case .roomLink: "room link"
        case .fingerprint: "fingerprint"
        case .pairingCode: "pairing code"
        }
    }

    var notThis: String { "This QR code is not a \(noun)." }

    var tooLong: String { "This is longer than any QR code holds, so it is not a \(noun)." }

    /// What `text` gives the screen that asked, or nil when it is not what was asked: a room link
    /// as `join_room` parses one (`isRoomLink`); the bare fingerprint of a fingerprint or a copied
    /// identity (`parseCopiedIdentity`, the CLI's reader); a pairing code as it is, for the
    /// review to read.
    func accepts(_ text: String) -> String? {
        switch self {
        case .roomLink: isRoomLink(text: text) ? text : nil
        case .fingerprint: (try? parseCopiedIdentity(text: text))?.fingerprint
        case .pairingCode: text
        }
    }
}

struct Scanner: View {
    @ObservedObject var phone: Phone
    let kind: ScanKind
    /// What was read, once, before the scanner closes.
    let found: (String) -> Void

    private enum Camera {
        /// Asking iOS for it, or starting it.
        case asking
        case on
        /// A call or another app took it, or it failed; it is tried again when free.
        case interrupted
        /// The person turned it off for Vox, or it is restricted.
        case off
        /// This device gives the app no camera.
        case none
    }

    @State private var camera = QRCamera()
    @State private var state = Camera.asking
    @State private var entry = ""
    @State private var said: String?
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL

    /// The camera may run: Vox is the active app and its node is open (IO-13).
    private var active: Bool { scenePhase == .active && phone.phase == .open }

    /// The most a QR code holds (version 40, error correction L, bytes).
    private static let most = 2953

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    switch state {
                    case .asking, .on:
                        ZStack {
                            if state == .on && active { CameraPreview(session: camera.session) }
                            RoundedRectangle(cornerRadius: 12)
                                .stroke(VoxTokens.Colors.accent, lineWidth: 3)
                                .padding(Space.s20)
                        }
                        .aspectRatio(1, contentMode: .fit)
                        .frame(maxWidth: .infinity)
                        .background(VoxTokens.Colors.bgBase)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .accessibilityHidden(true)
                        Text("Hold the QR code inside the frame.").secondaryText()
                    case .interrupted:
                        Text("The camera stopped: a call or another app is using it. Paste or type "
                            + "instead; scanning starts again when the camera is free.")
                            .accessibilityIdentifier("scan-interrupted")
                    case .off:
                        Text("The camera is off for Vox. Paste or type instead, or turn the camera on in "
                            + "Settings.")
                            .accessibilityIdentifier("scan-camera-off")
                        Button("Open Settings") {
                            if let settings = URL(string: UIApplication.openSettingsURLString) {
                                openURL(settings)
                            }
                        }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("scan-settings")
                    case .none:
                        Text("This iPhone gives Vox no camera to scan with. Paste or type instead.")
                            .accessibilityIdentifier("scan-no-camera")
                    }
                    if state == .interrupted || state == .off || state == .none {
                        TextField("Paste or type it", text: $entry)
                            .font(Theme.mono)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .voxField()
                            .accessibilityLabel("Instead of a scan, paste or type it")
                            .accessibilityIdentifier("scan-entry")
                        HStack(spacing: Space.s8) {
                            PasteButton(payloadType: String.self) { pasted in
                                if let first = pasted.first { read(first) }
                            }
                            .accessibilityIdentifier("scan-paste")
                            Button("Use") { read(entry) }
                                .buttonStyle(.voxPrimary)
                                .disabled(entry.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                .accessibilityIdentifier("scan-use")
                        }
                    }
                    if let said {
                        StateMark(kind: .danger, words: said).accessibilityIdentifier("scan-refusal")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle(kind.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                            camera.stop()
                            dismiss()
                        }
                        .accessibilityIdentifier("scan-cancel")
                }
            }
        }
        .task { await prepare() }
        .onChange(of: active) { _, now in
            guard now else {
                camera.stop()
                return
            }
            switch state {
            // Back from Settings, perhaps with the camera turned on.
            case .off:
                state = .asking
                Task { await prepare() }
            case .on, .interrupted: run()
            case .asking, .none: break
            }
        }
        .onChange(of: phone.generation) {
            camera.stop()
            entry = ""
            said = nil
            if active && state == .on { run() }
        }
        .onDisappear { camera.stop() }
        .onReceive(told(AVCaptureSession.wasInterruptedNotification)) { _ in
            if state == .on { state = .interrupted }
        }
        .onReceive(told(AVCaptureSession.interruptionEndedNotification)) { _ in
            if state == .interrupted && active { run() }
        }
        .onReceive(told(AVCaptureSession.didStartRunningNotification)) { _ in
            if state == .interrupted && active { state = .on }
        }
        .onReceive(told(AVCaptureSession.runtimeErrorNotification)) { note in
            guard state == .on || state == .interrupted else { return }
            state = .interrupted
            // Media services reset: the session is to be started again; any other failure waits
            // for the next return to the screen.
            let error = note.userInfo?[AVCaptureSessionErrorKey] as? AVError
            if error?.code == .mediaServicesWereReset && active { run() }
        }
    }

    /// The camera session's notification `name`, on the main queue.
    private func told(_ name: Notification.Name) -> AnyPublisher<Notification, Never> {
        NotificationCenter.default.publisher(for: name, object: camera.session)
            .receive(on: DispatchQueue.main)
            .eraseToAnyPublisher()
    }

    /// The camera, asked for when it has not been, then set up and run while it may.
    private func prepare() async {
        guard let device = AVCaptureDevice.default(for: .video) else {
            state = .none
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            break
        case .notDetermined:
            guard await AVCaptureDevice.requestAccess(for: .video) else {
                state = .off
                return
            }
        default:
            state = .off
            return
        }
        guard camera.configured || camera.configure(device) else {
            state = .none
            return
        }
        state = .on
        if active { run() }
    }

    /// A new capture run, ending any before it.
    private func run() {
        camera.run { read($0) }
    }

    /// What a code held, or what was pasted or typed instead: handed over once when it is what
    /// was asked, else said.
    private func read(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        guard text.utf8.count <= Self.most else {
            said = kind.tooLong
            return
        }
        guard let value = kind.accepts(text) else {
            said = kind.notThis
            return
        }
        camera.stop()
        found(value)
        dismiss()
    }
}

/// The camera, read for QR codes. Its session starts and stops on a queue of its own, as
/// AVCaptureSession asks; what a run reads arrives on the main queue, where runs start and stop.
final class QRCamera {
    let session = AVCaptureSession()
    private let output = AVCaptureMetadataOutput()
    private let queue = DispatchQueue(label: "vox.scanner")
    /// The current run's reader; a code queued for an earlier one finds its `read` gone.
    private var reader: Reader?

    var configured: Bool { !session.inputs.isEmpty }

    /// Whether the session reads `device`'s QR codes.
    func configure(_ device: AVCaptureDevice) -> Bool {
        guard let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input),
              session.canAddOutput(output)
        else { return false }
        session.addInput(input)
        session.addOutput(output)
        output.metadataObjectTypes = [.qr]
        return true
    }

    /// Start a run whose codes go to `read`, ending any run before it.
    func run(_ read: @escaping (String) -> Void) {
        stop()
        let reader = Reader(read)
        self.reader = reader
        output.setMetadataObjectsDelegate(reader, queue: .main)
        let session = session
        queue.async { if !session.isRunning { session.startRunning() } }
    }

    /// End the run: codes it already queued are dropped, and its `read` (which holds the screen
    /// that started it) is let go.
    func stop() {
        reader?.read = nil
        reader = nil
        output.setMetadataObjectsDelegate(nil, queue: nil)
        let session = session
        queue.async { if session.isRunning { session.stopRunning() } }
    }

    private final class Reader: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        var read: ((String) -> Void)?

        init(_ read: @escaping (String) -> Void) { self.read = read }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                            from connection: AVCaptureConnection) {
            guard let read, let code = objects.lazy
                .compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first
            else { return }
            read(code)
        }
    }
}

/// The camera's picture.
private struct CameraPreview: UIViewRepresentable {
    let session: AVCaptureSession

    func makeUIView(context: Context) -> Preview {
        let view = Preview()
        view.preview.session = session
        view.preview.videoGravity = .resizeAspectFill
        return view
    }

    func updateUIView(_ view: Preview, context: Context) {}

    final class Preview: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var preview: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }
}
