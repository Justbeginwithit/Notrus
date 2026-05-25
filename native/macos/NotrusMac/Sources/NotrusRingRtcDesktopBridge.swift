import CryptoKit
import Foundation

final class NotrusRingRtcDesktopBridge {
    private let queue = DispatchQueue(label: "notrus.ringrtc.desktop.bridge")
    private var process: Process?
    private var stdin: FileHandle?
    private var stdout: FileHandle?
    private var stderr: FileHandle?
    private var nextRequestId = 1
    private var lastLocalUserId: String?

    var isAvailable: Bool {
        Self.locateHelperScript() != nil &&
            Self.locateRingRtcModuleRoot() != nil &&
            Self.locateNodeInvocation() != nil
    }

    func start(localUserId: String) async throws {
        _ = try await request(command: "start", payload: ["localUserId": localUserId])
        lastLocalUserId = localUserId
    }

    func createOffer(
        callId: String,
        localUserId: String,
        remoteUserId: String,
        iceConfig: RelayIceServerConfig?,
        muted: Bool
    ) async throws -> NotrusCallMediaDescription {
        let response = try await request(
            command: "createOffer",
            payload: ringRtcRequestPayload(
                callId: callId,
                localUserId: localUserId,
                remoteUserId: remoteUserId,
                iceConfig: iceConfig,
                muted: muted
            )
        )
        return try description(from: response, key: "description", typeFallback: "offer")
    }

    func createAnswer(
        callId: String,
        localUserId: String,
        remoteUserId: String,
        iceConfig: RelayIceServerConfig?,
        remoteOffer: NotrusCallMediaDescription,
        muted: Bool
    ) async throws -> NotrusCallMediaDescription {
        var payload = ringRtcRequestPayload(
            callId: callId,
            localUserId: localUserId,
            remoteUserId: remoteUserId,
            iceConfig: iceConfig,
            muted: muted
        )
        payload["remoteOffer"] = remoteOffer.ringRtcJsonObject()
        let response = try await request(command: "createAnswer", payload: payload)
        return try description(from: response, key: "description", typeFallback: "answer")
    }

    func applyRemoteSignal(
        _ description: NotrusCallMediaDescription,
        localUserId: String,
        remoteUserId: String
    ) async throws -> [NotrusCallMediaDescription] {
        var payload: [String: Any] = [
            "localUserId": localUserId,
            "remoteUserId": remoteUserId,
            "description": description.ringRtcJsonObject(),
        ]
        if lastLocalUserId != localUserId {
            payload["localUserId"] = localUserId
        }
        let response = try await request(command: "apply", payload: payload)
        return descriptions(from: response["signals"] as? [[String: Any]])
    }

    func drainPendingSignals() async throws -> [NotrusCallMediaDescription] {
        let response = try await request(command: "drain", payload: [:])
        return descriptions(from: response["signals"] as? [[String: Any]])
    }

    func markCurrentSignalSent() {
        fireAndForget(command: "markSent", payload: [:])
    }

    func markCurrentSignalFailed() {
        fireAndForget(command: "markFailed", payload: [:])
    }

    func setMuted(_ muted: Bool) {
        fireAndForget(command: "setMuted", payload: ["muted": muted])
    }

    func stop() {
        fireAndForget(command: "stop", payload: [:])
    }

    func close() {
        queue.sync {
            _ = try? requestBlocking(command: "stop", payload: [:])
            stdin?.closeFile()
            stderr?.readabilityHandler = nil
            stderr?.closeFile()
            process?.terminate()
            process = nil
            stdin = nil
            stdout = nil
            stderr = nil
        }
    }

    private func ringRtcRequestPayload(
        callId: String,
        localUserId: String,
        remoteUserId: String,
        iceConfig: RelayIceServerConfig?,
        muted: Bool
    ) -> [String: Any] {
        [
            "outerCallId": callId,
            "localUserId": localUserId,
            "remoteUserId": remoteUserId,
            "iceServers": iceServerJson(iceConfig),
            "hideIp": iceConfig?.routingMode?.lowercased() == "turn-only",
            "muted": muted,
        ]
    }

    private func iceServerJson(_ iceConfig: RelayIceServerConfig?) -> [[String: Any]] {
        (iceConfig?.iceServers ?? []).map { server in
            [
                "urls": server.urls,
                "username": server.username ?? "",
                "credential": server.credential ?? "",
            ]
        }
    }

    private func request(command: String, payload: [String: Any]) async throws -> [String: Any] {
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                do {
                    continuation.resume(returning: try self.requestBlocking(command: command, payload: payload))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func fireAndForget(command: String, payload: [String: Any]) {
        queue.async {
            guard self.process?.isRunning == true else { return }
            _ = try? self.requestBlocking(command: command, payload: payload)
        }
    }

    private func requestBlocking(command: String, payload: [String: Any]) throws -> [String: Any] {
        try ensureStarted()
        guard let stdin, let stdout else {
            throw RelayClientError.requestFailed("RingRTC desktop helper is not connected.")
        }
        let requestId = nextRequestId
        nextRequestId += 1
        var request = payload
        request["id"] = requestId
        request["command"] = command
        let data = try JSONSerialization.data(withJSONObject: request, options: [])
        stdin.write(data)
        stdin.write(Data([0x0A]))
        while true {
            let line = try readLine(from: stdout)
            guard let responseData = line.data(using: .utf8),
                  let response = try JSONSerialization.jsonObject(with: responseData) as? [String: Any],
                  (response["id"] as? NSNumber)?.intValue == requestId
            else {
                continue
            }
            if (response["ok"] as? NSNumber)?.boolValue == true,
               let result = response["result"] as? [String: Any] {
                return result
            }
            let result = response["result"] as? [String: Any]
            let message = result?["message"] as? String ?? "RingRTC desktop helper command failed."
            throw RelayClientError.requestFailed(message)
        }
    }

    private func ensureStarted() throws {
        if let process, process.isRunning {
            return
        }
        guard let helperScript = Self.locateHelperScript() else {
            throw RelayClientError.requestFailed("RingRTC desktop helper script is missing from the macOS build.")
        }
        guard let moduleRoot = Self.locateRingRtcModuleRoot() else {
            throw RelayClientError.requestFailed("Install @signalapp/ringrtc to enable macOS RingRTC calls.")
        }
        guard let nodeInvocation = Self.locateNodeInvocation() else {
            throw RelayClientError.requestFailed("Node.js is required for the macOS RingRTC desktop helper.")
        }
        let inputPipe = Pipe()
        let outputPipe = Pipe()
        let errorPipe = Pipe()
        let errorReader = errorPipe.fileHandleForReading
        errorReader.readabilityHandler = { handle in
            _ = handle.availableData
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: nodeInvocation.executable)
        process.arguments = nodeInvocation.arguments + [helperScript.path]
        process.standardInput = inputPipe
        process.standardOutput = outputPipe
        process.standardError = errorPipe
        var environment = ProcessInfo.processInfo.environment
        environment["NOTRUS_RINGRTC_MODULE_ROOT"] = moduleRoot.path
        process.environment = environment
        try process.run()
        self.process = process
        self.stdin = inputPipe.fileHandleForWriting
        self.stdout = outputPipe.fileHandleForReading
        self.stderr = errorReader
    }

    private func readLine(from file: FileHandle) throws -> String {
        var data = Data()
        while true {
            let next = file.readData(ofLength: 1)
            if next.isEmpty {
                throw RelayClientError.requestFailed("RingRTC desktop helper exited before responding.")
            }
            if next.first == 0x0A {
                return String(data: data, encoding: .utf8) ?? ""
            }
            data.append(next)
        }
    }

    private func description(
        from response: [String: Any],
        key: String,
        typeFallback: String
    ) throws -> NotrusCallMediaDescription {
        guard let object = response[key] as? [String: Any] else {
            throw RelayClientError.requestFailed("RingRTC desktop helper returned no \(typeFallback) description.")
        }
        return try description(from: object, typeFallback: typeFallback)
    }

    private func descriptions(from objects: [[String: Any]]?) -> [NotrusCallMediaDescription] {
        (objects ?? []).compactMap { try? description(from: $0, typeFallback: $0["type"] as? String ?? "opaque") }
    }

    private func description(
        from object: [String: Any],
        typeFallback: String
    ) throws -> NotrusCallMediaDescription {
        let type = object["type"] as? String ?? typeFallback
        return NotrusCallMediaDescription(
            type: type,
            sdp: NotrusCallMediaDescription.ringRtcPlaceholderSdp(type: type),
            iceCandidates: [],
            iceCandidatePolicy: "all-candidates",
            ringRtcCallId: Self.stringValue(object["ringRtcCallId"]),
            ringRtcPayload: object["ringRtcPayload"] as? String,
            ringRtcIceCandidates: object["ringRtcIceCandidates"] as? [String] ?? [],
            ringRtcRemoteDeviceId: (object["ringRtcRemoteDeviceId"] as? NSNumber)?.intValue ?? 1
        )
    }

    private static func locateHelperScript() -> URL? {
        for candidate in bundledHelperCandidates() where FileManager.default.fileExists(atPath: candidate.path) {
            return candidate
        }
        return candidateRepositoryRoots()
            .map { $0.appendingPathComponent("native/macos/NotrusMac/Sources/Resources/NotrusRingRtcDesktopHelper.mjs") }
            .first { FileManager.default.fileExists(atPath: $0.path) }
    }

    private static func locateRingRtcModuleRoot() -> URL? {
        if let override = ProcessInfo.processInfo.environment["NOTRUS_RINGRTC_MODULE_ROOT"], !override.isEmpty {
            return URL(fileURLWithPath: override)
        }
        return candidateRepositoryRoots().first { root in
            FileManager.default.fileExists(
                atPath: root
                    .appendingPathComponent("node_modules/@signalapp/ringrtc/package.json")
                    .path
            )
        }
    }

    private static func locateNodeInvocation() -> (executable: String, arguments: [String])? {
        if let override = ProcessInfo.processInfo.environment["NOTRUS_NODE_PATH"],
           FileManager.default.isExecutableFile(atPath: override) {
            return (override, [])
        }
        for candidate in ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"] {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return (candidate, [])
            }
        }
        if let pathNode = findExecutableInPath("node") {
            return (pathNode, [])
        }
        return nil
    }

    private static func findExecutableInPath(_ name: String) -> String? {
        let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
        for directory in path.split(separator: ":").map(String.init) {
            let candidate = URL(fileURLWithPath: directory).appendingPathComponent(name).path
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return nil
    }

    private static func candidateRepositoryRoots() -> [URL] {
        var roots: [URL] = []
        var current = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        for _ in 0..<8 {
            roots.append(current)
            current.deleteLastPathComponent()
        }
        if let resourcePath = Bundle.main.resourceURL {
            roots.append(resourcePath)
            roots.append(resourcePath.deletingLastPathComponent().deletingLastPathComponent())
        }
        return roots
    }

    private static func bundledHelperCandidates() -> [URL] {
        let bundleName = "NotrusMac_NotrusMac.bundle"
        var candidates: [URL] = []
        if let resourceURL = Bundle.main.resourceURL {
            candidates.append(
                resourceURL
                    .appendingPathComponent(bundleName)
                    .appendingPathComponent("NotrusRingRtcDesktopHelper.mjs")
            )
        }
        candidates.append(
            Bundle.main.bundleURL
                .appendingPathComponent(bundleName)
                .appendingPathComponent("NotrusRingRtcDesktopHelper.mjs")
        )
        return candidates
    }

    private static func stringValue(_ value: Any?) -> String? {
        if let string = value as? String, !string.isEmpty {
            return string
        }
        if let number = value as? NSNumber {
            return number.stringValue
        }
        return nil
    }
}

extension NotrusRingRtcDesktopBridge: @unchecked Sendable {}

private extension NotrusCallMediaDescription {
    func ringRtcJsonObject() -> [String: Any] {
        [
            "type": type,
            "ringRtcCallId": ringRtcCallId as Any,
            "ringRtcPayload": ringRtcPayload as Any,
            "ringRtcIceCandidates": ringRtcIceCandidates,
            "ringRtcRemoteDeviceId": ringRtcRemoteDeviceId,
        ]
    }
}
