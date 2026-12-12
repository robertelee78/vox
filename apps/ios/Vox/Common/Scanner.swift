// Scan a QR code (S28; ADR-057 IO-23, H-33): the one scanner, for a room link (Join, S5), a
// fingerprint (Compare, S9) and, with H-37, a computer's pairing code (Add Computer). It reads the
// camera through AVFoundation's QR metadata output and hands what it read, a plain string, to the
// screen that opened it, which puts it where a paste goes: a scan opens, joins and trusts nothing.
//
// - What a code holds is untrusted: it is trimmed, refused when longer than any QR code can hold
//   (2,953 bytes: version 40 at error correction L), and read by the parser that screen's entry
//   is read with (`ScanKind.accepts`). A code that is not what was asked is said, and the scanner
//   stays open.
// - The camera is asked for on the first scan, iOS showing the Info.plist's
//   NSCameraUsageDescription. When it is off for Vox, that is said with Open Settings; when it is
//   off or there is no camera (the simulator has none), a field to paste or type into goes
//   through the same `read` as a code the camera saw.
// - IO-13: while Vox is not the active app or the node is not open, the camera session is stopped
//   and its preview covered (S3's cover); it starts again when both are back. What the field
//   holds is cleared when the node's generation moves.

import AVFoundation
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

    var title: String {
        switch self {
        case .roomLink: "Scan a room link"
        case .fingerprint: "Scan a fingerprint"
        case .pairingCode: "Scan a pairing code"
        }
    }

    var notThis: String {
        switch self {
        case .roomLink: "This QR code is not a room link."
        case .fingerprint: "This QR code is not a fingerprint."
        case .pairingCode: "This QR code is not a pairing code."
        }
    }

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
                            if state == .on { CameraPreview(session: camera.session) }
                            RoundedRectangle(cornerRadius: 12)
                                .stroke(VoxTokens.Colors.accent, lineWidth: 3)
                                .padding(Space.s20)
                            if !active { Cover() }
                        }
                        .aspectRatio(1, contentMode: .fit)
                        .frame(maxWidth: .infinity)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .accessibilityHidden(true)
                        Text("Hold the QR code inside the frame.").secondaryText()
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
                    if state == .off || state == .none {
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
                    Button("Cancel") { dismiss() }
                        .accessibilityIdentifier("scan-cancel")
                }
            }
        }
        .task { await start() }
        .onChange(of: active) { _, now in
            if now && state == .on { camera.start() } else { camera.stop() }
        }
        .onChange(of: phone.generation) {
            entry = ""
            said = nil
        }
        .onDisappear { camera.stop() }
    }

    /// The camera, asked for on the first scan.
    private func start() async {
        guard let device = AVCaptureDevice.default(for: .video) else {
            state = .none
            return
        }
        var allowed = AVCaptureDevice.authorizationStatus(for: .video) == .authorized
        if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
            allowed = await AVCaptureDevice.requestAccess(for: .video)
        }
        guard allowed else {
            state = .off
            return
        }
        guard camera.configure(device) else {
            state = .none
            return
        }
        camera.read = { read($0) }
        state = .on
        if active { camera.start() }
    }

    /// What a code held, or what was pasted or typed instead: handed over once when it is what
    /// was asked, else said.
    private func read(_ text: String) {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        guard text.utf8.count <= Self.most, let value = kind.accepts(text) else {
            said = kind.notThis
            return
        }
        camera.read = nil
        camera.stop()
        found(value)
        dismiss()
    }
}

/// The camera, read for QR codes. Its session starts and stops on a queue of its own, as
/// AVCaptureSession asks; what it reads arrives on the main queue.
final class QRCamera: NSObject, AVCaptureMetadataOutputObjectsDelegate {
    let session = AVCaptureSession()
    /// Given each QR code's text as it is seen.
    var read: ((String) -> Void)?
    private let queue = DispatchQueue(label: "vox.scanner")

    /// Whether the session reads `device`'s QR codes.
    func configure(_ device: AVCaptureDevice) -> Bool {
        guard let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input)
        else { return false }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        return true
    }

    func start() {
        let session = session
        queue.async { if !session.isRunning { session.startRunning() } }
    }

    func stop() {
        let session = session
        queue.async { if session.isRunning { session.stopRunning() } }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                        from connection: AVCaptureConnection) {
        guard let code = objects.lazy
            .compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first
        else { return }
        read?(code)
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
