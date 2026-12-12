// Apparatus: the hands and eyes of `crates/vox-tui/tests/ffi_swift_proof.rs`'s iPhone app
// journeys (ADR-057 IO-8; ADR-018 §9.1 as IO-8 amends it). The journey, its scratch `vox daemon`
// and every verdict live in that cargo proof; this test only does what it is told to the real app,
// as a person would through the screen, and says what is on the screen. It decides nothing.
//
// It connects to the proof on 127.0.0.1:$VOX_PROOF_PORT (given to xcodebuild as
// TEST_RUNNER_VOX_PROOF_PORT) and answers one JSON line for each JSON line it is sent:
//
//   {"do":"launch"}                   launch the app afresh (`"env"`: its launch environment, which
//                                     only a proof build reads, App/ProofStaging.swift)
//   {"do":"terminate"} {"do":"activate"}
//   {"do":"home"}                     press the Home button: Vox leaves the screen
//   {"do":"lock"} {"do":"unlock"}     lock the simulated phone; wake and unlock it
//   {"do":"find","id":ID,"within":S} wait up to S seconds for the element; its label and value
//   {"do":"gone","id":ID,"within":S} wait up to S seconds for the element to be gone
//   {"do":"tap","id":ID,"within":S}  find it, then tap it
//   {"do":"type","id":ID,"text":T,"within":S}   find it, tap it, type T ("replace":true: delete
//                                     what the field holds first, as a person clears it;
//                                     "at_once":true: one typeText for a long text, plain fields
//                                     only)
//   {"do":"first","ids":[ID…],"within":S}  wait up to S seconds for any of the elements; which
//   {"do":"labeled","text":T,"within":S}   wait up to S seconds for an element whose label holds T
//                                     ("tap":true: then tap it, as a person taps a row they read)
//   {"do":"press","id":ID,"within":S}   find it, then press and hold it, as a long press
//   {"do":"back"}                     the navigation bar's back button, as a person goes back
//   {"do":"codes","id":ID,"within":S} scroll to it, then the QR codes CoreImage finds in its pixels
//   {"do":"labels"}                   every element on the screen with an identifier or a label:
//                                     `shown`, [{"id","label"}] (what VoiceOver says of each)
//   {"do":"read","id":ID,"within":S} scroll to it, then the words recognised in its pixels
//   {"do":"done"}                     end
//
// Every answer carries `ok`, the app's state (XCUIApplication.State: 1 not running, 4 running in
// the foreground) and every alert on the screen, the app's own and the system's (a permission
// prompt is the system's), so the proof can attribute what it was not given: a give-up with the
// app running is the proof's to call, never this test's.

import CoreImage
import Vision
import XCTest

final class Driven: XCTestCase {
    private var app = XCUIApplication()
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    func testDrivenByTheProof() throws {
        guard let port = ProcessInfo.processInfo.environment["VOX_PROOF_PORT"].flatMap(UInt16.init) else {
            XCTFail("APPARATUS: NOT RUN: this test is driven by crates/vox-tui/tests/ffi_swift_proof.rs, "
                + "which sets TEST_RUNNER_VOX_PROOF_PORT")
            return
        }
        let line = try Line(port: port)
        while let request = try line.read() {
            let what = request["do"] as? String ?? ""
            if what == "done" {
                try line.write(["ok": true])
                return
            }
            var answer = act(what, request)
            answer["state"] = app.state.rawValue
            answer["alerts"] = alerts()
            try line.write(answer)
        }
    }

    private func act(_ what: String, _ request: [String: Any]) -> [String: Any] {
        let id = request["id"] as? String ?? ""
        let within = request["within"] as? Double ?? 0
        switch what {
        case "launch":
            app = XCUIApplication()
            app.launchEnvironment = request["env"] as? [String: String] ?? [:]
            app.launch()
            return ["ok": true]
        case "terminate":
            app.terminate()
            return ["ok": true]
        case "activate":
            app.activate()
            return ["ok": true]
        case "home":
            XCUIDevice.shared.press(.home)
            return ["ok": true]
        case "lock":
            XCUIDevice.shared.perform(NSSelectorFromString("pressLockButton"))
            return ["ok": true]
        case "unlock":
            // The simulated phone has no passcode: waking it and pressing Home unlocks it.
            XCUIDevice.shared.press(.home)
            XCUIDevice.shared.press(.home)
            return ["ok": true]
        case "find":
            return seen(element(id), within)
        case "labeled":
            let text = request["text"] as? String ?? ""
            let found = app.descendants(matching: .any)
                .matching(NSPredicate(format: "label CONTAINS %@", text)).firstMatch
            var answer = seen(found, within)
            if answer["ok"] as? Bool == true {
                answer["id"] = found.identifier
                if request["tap"] as? Bool == true { found.tap() }
            }
            return answer
        case "gone":
            let gone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"),
                                                 object: element(id))
            let ok = XCTWaiter().wait(for: [gone], timeout: within) == .completed
            return ok ? ["ok": true] : ["ok": false, "screen": screen()]
        case "labels":
            guard app.state == .runningForeground, let root = try? app.snapshot() else {
                return ["ok": false, "screen": screen()]
            }
            var shown: [[String: String]] = []
            var left: [any XCUIElementSnapshot] = [root]
            while let next = left.popLast() {
                if !next.identifier.isEmpty || !next.label.isEmpty {
                    shown.append(["id": next.identifier, "label": next.label])
                }
                left += next.children
            }
            return ["ok": true, "shown": shown]
        case "press":
            var answer = seen(element(id), within)
            if answer["ok"] as? Bool == true { element(id).press(forDuration: 1.2) }
            return answer
        case "back":
            let back = app.navigationBars.buttons.firstMatch
            guard back.waitForExistence(timeout: within) else { return ["ok": false, "screen": screen()] }
            back.tap()
            return ["ok": true]
        case "first":
            let ids = request["ids"] as? [String] ?? []
            let until = Date().addingTimeInterval(within)
            repeat {
                if let found = ids.first(where: { element($0).exists }) {
                    var answer = seen(element(found), 0)
                    answer["id"] = found
                    return answer
                }
                Thread.sleep(forTimeInterval: 0.25)
            } while Date() < until
            return ["ok": false, "screen": screen()]
        case "tap":
            var answer = seen(element(id), within)
            if answer["ok"] as? Bool == true { element(id).tap() }
            answer["tapped"] = answer["ok"]
            return answer
        case "type":
            var answer = seen(element(id), within)
            if answer["ok"] as? Bool == true {
                let field = element(id)
                field.tap()
                // Type only once the keyboard is up: keys sent before it are lost.
                _ = app.keyboards.firstMatch.waitForExistence(timeout: within)
                // One key at a time: a secure field in the iOS 27 simulator took only the first
                // key of a string typed at once (seen 2026-12-10), as a person never types.
                let text = request["text"] as? String ?? ""
                if request["replace"] as? Bool == true {
                    let held = "\(field.value ?? "")"
                    field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: held.count))
                }
                if request["at_once"] as? Bool == true {
                    field.typeText(text)
                } else {
                    for key in text { field.typeText(String(key)) }
                }
                let value = "\(field.value ?? "")"
                answer["value"] = value
                if value.count != text.count { answer["screen"] = screen() }
            }
            return answer
        case "read":
            // Read the element's rendered pixels, including any visible truncation.
            var answer = seen(element(id), within)
            guard answer["ok"] as? Bool == true else { return answer }
            let target = element(id)
            for _ in 0..<40 where !(target.isHittable && app.frame.contains(target.frame)) {
                app.swipeUp()
            }
            answer = seen(target, within)
            answer["hittable"] = target.isHittable
            answer.merge(words(in: target.screenshot().image)) { $1 }
            return answer
        case "codes":
            // The QR codes the element's rendered pixels hold, as a camera would read them.
            var answer = seen(element(id), within)
            guard answer["ok"] as? Bool == true else { return answer }
            let target = element(id)
            for _ in 0..<40 where !(target.isHittable && app.frame.contains(target.frame)) {
                app.swipeUp()
            }
            answer = seen(target, within)
            answer.merge(codes(in: target.screenshot().image)) { $1 }
            return answer
        default:
            return ["ok": false, "why": "APPARATUS: the driver has no \(what)"]
        }
    }

    /// The element whose identifier is `id`, else whose label is: a system sheet's button (a
    /// confirmation dialog's) carries no identifier the app gave it.
    private func element(_ id: String) -> XCUIElement {
        app.descendants(matching: .any)
            .matching(NSPredicate(format: "identifier == %@ OR label == %@", id, id)).firstMatch
    }

    /// The element's words, value and geometry, or what the screen holds.
    private func seen(_ element: XCUIElement, _ within: Double) -> [String: Any] {
        guard element.waitForExistence(timeout: within) else { return ["ok": false, "screen": screen()] }
        let f = element.frame, w = app.frame
        return ["ok": true, "label": element.label, "value": "\(element.value ?? "")",
                "enabled": element.isEnabled,
                "frame": [f.minX, f.minY, f.width, f.height], "window": [w.width, w.height]]
    }

    private func words(in image: UIImage) -> [String: Any] {
        guard let cg = image.cgImage else { return ["read_error": "the screenshot has no bitmap"] }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        do {
            try VNImageRequestHandler(cgImage: cg).perform([request])
        } catch {
            return ["read_error": "\(error)"]
        }
        return ["text": (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }]
    }

    /// The payloads of the QR codes CoreImage's detector finds in `image`. (Vision's newer barcode
    /// revisions need an inference context the simulator may not give.)
    private func codes(in image: UIImage) -> [String: Any] {
        guard let cg = image.cgImage else { return ["codes_error": "the screenshot has no bitmap"] }
        guard let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                        options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        else { return ["codes_error": "CoreImage gave no QR detector"] }
        let found = detector.features(in: CIImage(cgImage: cg))
        return ["codes": found.compactMap { ($0 as? CIQRCodeFeature)?.messageString }]
    }

    /// What is on the screen, for a reader of a give-up.
    private func screen() -> String {
        String(app.debugDescription.prefix(6000))
    }

    /// Every alert on the screen: the app's and the system's.
    private func alerts() -> [String] {
        // A query of an app that is not running fails the test: ask it only while it runs.
        let own = app.state == .runningForeground ? app.alerts.allElementsBoundByIndex : []
        return (own + springboard.alerts.allElementsBoundByIndex).map(\.label)
    }
}

/// One JSON object per line over a TCP connection to the proof.
private final class Line {
    private let fd: Int32
    private var buffer = Data()

    init(port: UInt16) throws {
        fd = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard fd >= 0, connected == 0 else {
            throw NSError(domain: "APPARATUS: could not reach the proof on 127.0.0.1:\(port)",
                          code: Int(errno))
        }
    }

    deinit { close(fd) }

    func read() throws -> [String: Any]? {
        while true {
            if let nl = buffer.firstIndex(of: 0x0A) {
                let body = buffer[buffer.startIndex..<nl]
                buffer = Data(buffer[(nl + 1)...])
                return try JSONSerialization.jsonObject(with: body) as? [String: Any]
            }
            var chunk = [UInt8](repeating: 0, count: 65536)
            let n = recv(fd, &chunk, chunk.count, 0)
            guard n > 0 else { return nil }
            buffer.append(contentsOf: chunk[0..<n])
        }
    }

    func write(_ object: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: object)
        data.append(0x0A)
        _ = data.withUnsafeBytes { send(fd, $0.baseAddress, data.count, 0) }
    }
}
