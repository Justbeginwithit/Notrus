import AVFoundation
import CryptoKit
import Darwin
import Foundation
import ObjectiveC

private typealias NotrusObjCSessionBlock = @convention(block) (NSObject?, NSError?) -> Void
private typealias NotrusObjCSetBlock = @convention(block) (NSError?) -> Void
private typealias NotrusObjCIceBlock = @convention(block) (NSError?) -> Void

private let notrusObjCMessageSendPointer: UnsafeMutableRawPointer = {
    guard let handle = dlopen(nil, RTLD_NOW),
          let symbol = dlsym(handle, "objc_msgSend")
    else {
        fatalError("objc_msgSend is unavailable.")
    }
    return symbol
}()

private func notrusObjCMessage<T>(_ signature: T.Type) -> T {
    unsafeBitCast(notrusObjCMessageSendPointer, to: signature)
}

struct NotrusCallIceCandidate: Codable, Equatable {
    let sdpMid: String?
    let sdpMLineIndex: Int32
    let sdp: String
}

struct NotrusCallMediaDescription: Codable, Equatable {
    let type: String
    let sdp: String
    let iceCandidates: [NotrusCallIceCandidate]
    let iceCandidatePolicy: String
    let ringRtcCallId: String?
    let ringRtcPayload: String?
    let ringRtcIceCandidates: [String]
    let ringRtcRemoteDeviceId: Int

    var isRingRtc: Bool {
        ringRtcCallId != nil ||
            ringRtcPayload != nil ||
            !ringRtcIceCandidates.isEmpty ||
            sdp.contains("a=notrus-media-engine:signal-ringrtc-call-manager")
    }

    func jsonObject(forceTurnOnly: Bool) -> [String: Any] {
        var object: [String: Any] = [
            "type": type,
            "sdp": sdp,
            "iceCandidates": iceCandidates.map { candidate in
                [
                    "sdpMid": candidate.sdpMid as Any,
                    "sdpMLineIndex": candidate.sdpMLineIndex,
                    "sdp": candidate.sdp,
                ]
            },
            "iceCandidatePolicy": forceTurnOnly ? "relay-only" : iceCandidatePolicy,
            "dtlsSrtp": true,
            "identityBinding": "notrus-signed-call-signal-v1",
        ]
        if let ringRtcCallId {
            object["ringRtcCallId"] = ringRtcCallId
        }
        if let ringRtcPayload {
            object["ringRtcPayload"] = ringRtcPayload
        }
        if !ringRtcIceCandidates.isEmpty {
            object["ringRtcIceCandidates"] = ringRtcIceCandidates
        }
        if isRingRtc {
            object["ringRtcRemoteDeviceId"] = ringRtcRemoteDeviceId
        }
        return object
    }

    func requiringDtlsFingerprint(role: String) throws -> NotrusCallMediaDescription {
        if isRingRtc {
            return self
        }
        let hasFingerprint = sdp
            .components(separatedBy: .newlines)
            .contains { $0.lowercased().hasPrefix("a=fingerprint:") }
        guard hasFingerprint else {
            throw RelayClientError.requestFailed("WebRTC \(role) SDP is missing its DTLS fingerprint.")
        }
        return self
    }

    func ensuringDtlsFingerprint(role: String, certificate: NSObject?) throws -> NotrusCallMediaDescription {
        if isRingRtc {
            return self
        }
        if sdp.components(separatedBy: .newlines).contains(where: { $0.lowercased().hasPrefix("a=fingerprint:") }) {
            return self
        }
        guard let certificatePem = certificate?.value(forKey: "certificate") as? String,
              let fingerprint = Self.certificateSha256Fingerprint(certificatePem)
        else {
            throw RelayClientError.requestFailed("WebRTC \(role) SDP is missing its DTLS fingerprint.")
        }
        var lines = sdp
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "\r")) }
            .filter { !$0.isEmpty }
        let insertIndex = lines.firstIndex { $0.lowercased().hasPrefix("m=") } ?? lines.endIndex
        lines.insert("a=fingerprint:sha-256 \(fingerprint)", at: insertIndex)
        if !lines.contains(where: { $0.lowercased().hasPrefix("a=setup:") }) {
            lines.insert(type.lowercased() == "answer" ? "a=setup:active" : "a=setup:actpass", at: lines.index(after: insertIndex))
        }
        return try NotrusCallMediaDescription(
            type: type,
            sdp: lines.joined(separator: "\r\n") + "\r\n",
            iceCandidates: iceCandidates,
            iceCandidatePolicy: iceCandidatePolicy,
            ringRtcCallId: ringRtcCallId,
            ringRtcPayload: ringRtcPayload,
            ringRtcIceCandidates: ringRtcIceCandidates,
            ringRtcRemoteDeviceId: ringRtcRemoteDeviceId
        ).requiringDtlsFingerprint(role: role)
    }

    static func ringRtcPlaceholderSdp(type: String) -> String {
        [
            "v=0",
            "o=notrus-ringrtc 0 0 IN IP4 0.0.0.0",
            "s=Notrus Signal RingRTC opaque \(type)",
            "t=0 0",
            "a=notrus-media-engine:signal-ringrtc-call-manager",
            "a=notrus-identity-binding:notrus-signed-call-signal-v1",
        ].joined(separator: "\r\n") + "\r\n"
    }

    private static func certificateSha256Fingerprint(_ pem: String) -> String? {
        let body = pem
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
            .joined()
        guard let der = Data(base64Encoded: body) else { return nil }
        return SHA256.hash(data: der)
            .map { String(format: "%02X", $0) }
            .joined(separator: ":")
    }
}

final class NotrusCallMediaEngine {
    private let factory: NSObject?
    private let ringRtcBridge = NotrusRingRtcDesktopBridge()
    private var audioSource: NSObject?
    private var audioTrack: NSObject?
    private var peerConnection: NSObject?
    private var peerCertificate: NSObject?
    private var observer: NotrusCallPeerObserver?
    private var microphonePrewarmSession: AVCaptureSession?
    private var microphonePrewarmOutput: AVCaptureAudioDataOutput?
    private let microphonePrewarmQueue = DispatchQueue(label: "notrus.call.microphone.prewarm")
    private let microphonePrewarmSink = NotrusAudioCaptureSink()
    private var muted = false
    var statusHandler: ((String) -> Void)?

    init() {
        factory = Self.makeObject(className: "RTCPeerConnectionFactory")
    }

    var mediaEngineName: String {
        ringRtcBridge.isAvailable ? "signal-ringrtc-call-manager" : "native-webrtc-audio"
    }

    func startLocalAudio(muted: Bool) -> String {
        self.muted = muted
        if ringRtcBridge.isAvailable {
            prewarmMicrophoneCapture()
            ringRtcBridge.setMuted(muted)
            return "Signal RingRTC desktop call engine is ready; macOS microphone capture is prewarmed for this call."
        }
        prewarmMicrophoneCapture()
        guard let track = ensureAudioTrack() else {
            return "macOS WebRTC framework is unavailable; microphone capture cannot start."
        }
        track.setValue(!muted, forKey: "isEnabled")
        return "WebRTC microphone track is ready; macOS microphone capture is active."
    }

    func createOffer(
        callId: String,
        iceConfig: RelayIceServerConfig?,
        localUserId: String,
        remoteUserId: String
    ) async throws -> NotrusCallMediaDescription {
        if ringRtcBridge.isAvailable {
            return try await ringRtcBridge.createOffer(
                callId: callId,
                localUserId: localUserId,
                remoteUserId: remoteUserId,
                iceConfig: iceConfig,
                muted: muted
            )
        }
        let peerConnection = try resetPeerConnection(callId: callId, iceConfig: iceConfig)
        guard let track = ensureAudioTrack() else {
            throw RelayClientError.requestFailed("macOS WebRTC audio track could not be created.")
        }
        ObjCRuntime.sendAddTrack(peerConnection, track: track, streamIds: ["notrus-voice"])
        let offer = try await ObjCRuntime.createSessionDescription(peerConnection, offer: true)
        try await ObjCRuntime.setSessionDescription(peerConnection, description: offer, local: true)
        await observer?.waitForIceGathering(timeoutNanoseconds: 5_000_000_000)
        return try Self.mediaDescription(
            from: offer,
            iceCandidates: observer?.localCandidates ?? [],
            forceTurnOnly: forceTurnOnly(iceConfig)
        ).ensuringDtlsFingerprint(role: "offer", certificate: peerCertificate)
    }

    func createAnswer(
        callId: String,
        iceConfig: RelayIceServerConfig?,
        remoteOffer: NotrusCallMediaDescription,
        localUserId: String,
        remoteUserId: String
    ) async throws -> NotrusCallMediaDescription {
        if remoteOffer.isRingRtc {
            guard ringRtcBridge.isAvailable else {
                throw RelayClientError.requestFailed(
                    "This call uses Signal RingRTC. Install @signalapp/ringrtc for the macOS helper or use another RingRTC-capable client."
                )
            }
            return try await ringRtcBridge.createAnswer(
                callId: callId,
                localUserId: localUserId,
                remoteUserId: remoteUserId,
                iceConfig: iceConfig,
                remoteOffer: remoteOffer,
                muted: muted
            )
        }
        let peerConnection = try resetPeerConnection(callId: callId, iceConfig: iceConfig)
        guard let track = ensureAudioTrack() else {
            throw RelayClientError.requestFailed("macOS WebRTC audio track could not be created.")
        }
        ObjCRuntime.sendAddTrack(peerConnection, track: track, streamIds: ["notrus-voice"])
        try await ObjCRuntime.setSessionDescription(peerConnection, description: try Self.sessionDescription(from: remoteOffer), local: false)
        for candidate in remoteOffer.iceCandidates {
            if let rtcCandidate = Self.iceCandidate(from: candidate) {
                await ObjCRuntime.addIceCandidate(peerConnection, candidate: rtcCandidate)
            }
        }
        let answer = try await ObjCRuntime.createSessionDescription(peerConnection, offer: false)
        try await ObjCRuntime.setSessionDescription(peerConnection, description: answer, local: true)
        await observer?.waitForIceGathering(timeoutNanoseconds: 5_000_000_000)
        return try Self.mediaDescription(
            from: answer,
            iceCandidates: observer?.localCandidates ?? [],
            forceTurnOnly: forceTurnOnly(iceConfig)
        ).ensuringDtlsFingerprint(role: "answer", certificate: peerCertificate)
    }

    func applyRemoteDescription(
        _ description: NotrusCallMediaDescription,
        localUserId: String,
        remoteUserId: String
    ) async throws -> [NotrusCallMediaDescription] {
        if description.isRingRtc {
            guard ringRtcBridge.isAvailable else {
                throw RelayClientError.requestFailed(
                    "This call uses Signal RingRTC, but the macOS RingRTC helper is unavailable."
                )
            }
            return try await ringRtcBridge.applyRemoteSignal(
                description,
                localUserId: localUserId,
                remoteUserId: remoteUserId
            )
        }
        guard let peerConnection else { return [] }
        _ = try description.requiringDtlsFingerprint(role: description.type)
        try await ObjCRuntime.setSessionDescription(peerConnection, description: try Self.sessionDescription(from: description), local: false)
        for candidate in description.iceCandidates {
            if let rtcCandidate = Self.iceCandidate(from: candidate) {
                await ObjCRuntime.addIceCandidate(peerConnection, candidate: rtcCandidate)
            }
        }
        return []
    }

    func drainPendingIceCandidates() async -> [NotrusCallMediaDescription] {
        guard ringRtcBridge.isAvailable else { return [] }
        return (try? await ringRtcBridge.drainPendingSignals()) ?? []
    }

    func markCurrentSignalSent() {
        ringRtcBridge.markCurrentSignalSent()
    }

    func markCurrentSignalFailed() {
        ringRtcBridge.markCurrentSignalFailed()
    }

    func setMuted(_ muted: Bool) {
        self.muted = muted
        ringRtcBridge.setMuted(muted)
        audioTrack?.setValue(!muted, forKey: "isEnabled")
    }

    func stopLocalAudio() {
        ringRtcBridge.stop()
        if let peerConnection {
            ObjCRuntime.sendVoid(peerConnection, selector: NSSelectorFromString("close"))
        }
        peerConnection = nil
        peerCertificate = nil
        observer = nil
        audioTrack?.setValue(false, forKey: "isEnabled")
        audioTrack = nil
        audioSource = nil
        microphonePrewarmSession?.stopRunning()
        microphonePrewarmSession = nil
        microphonePrewarmOutput = nil
    }

    func availableInputDeviceNames() -> [String] {
        AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInMicrophone],
            mediaType: .audio,
            position: .unspecified
        ).devices.map(\.localizedName)
    }

    private func ensureAudioTrack() -> NSObject? {
        if let audioTrack {
            return audioTrack
        }
        guard let factory else { return nil }
        let constraints = ObjCRuntime.mediaConstraints(
            mandatory: nil,
            optional: [
                "googEchoCancellation": "true",
                "googAutoGainControl": "true",
                "googNoiseSuppression": "true",
                "googHighpassFilter": "true",
            ]
        )
        guard
            let source = ObjCRuntime.audioSource(factory, constraints: constraints),
            let track = ObjCRuntime.audioTrack(factory, source: source, trackId: "notrus-audio-\(UUID().uuidString)")
        else {
            return nil
        }
        track.setValue(!muted, forKey: "isEnabled")
        audioSource = source
        audioTrack = track
        return track
    }

    private func prewarmMicrophoneCapture() {
        guard microphonePrewarmSession == nil else { return }
        guard AVCaptureDevice.authorizationStatus(for: .audio) == .authorized else {
            handlePeerStatus("macOS microphone permission is not authorized.")
            return
        }
        guard let device = AVCaptureDevice.default(for: .audio),
              let input = try? AVCaptureDeviceInput(device: device)
        else {
            handlePeerStatus("macOS microphone device is unavailable.")
            return
        }
        let session = AVCaptureSession()
        let output = AVCaptureAudioDataOutput()
        output.setSampleBufferDelegate(microphonePrewarmSink, queue: microphonePrewarmQueue)
        session.beginConfiguration()
        if session.canAddInput(input) {
            session.addInput(input)
        }
        if session.canAddOutput(output) {
            session.addOutput(output)
            microphonePrewarmOutput = output
        }
        session.commitConfiguration()
        microphonePrewarmSession = session
        DispatchQueue.global(qos: .userInitiated).async { [weak self, weak session] in
            session?.startRunning()
            self?.handlePeerStatus("macOS microphone capture prewarmed.")
        }
    }

    private func handlePeerStatus(_ status: String) {
        statusHandler?(status)
    }

    private func resetPeerConnection(callId: String, iceConfig: RelayIceServerConfig?) throws -> NSObject {
        if let peerConnection {
            ObjCRuntime.sendVoid(peerConnection, selector: NSSelectorFromString("close"))
        }
        guard let factory else {
            throw RelayClientError.requestFailed("macOS WebRTC framework is unavailable for call \(callId).")
        }
        guard let configuration = Self.makeObject(className: "RTCConfiguration") else {
            throw RelayClientError.requestFailed("macOS WebRTC configuration could not be created for call \(callId).")
        }
        let certificate = ObjCRuntime.generateCertificate()
        configuration.setValue(1, forKey: "sdpSemantics") // RTCSdpSemanticsUnifiedPlan
        configuration.setValue(1, forKey: "keyType") // RTCEncryptionKeyTypeECDSA
        if let certificate {
            configuration.setValue(certificate, forKey: "certificate")
        }
        configuration.setValue(iceServers(iceConfig), forKey: "iceServers")
        configuration.setValue(forceTurnOnly(iceConfig) ? 1 : 3, forKey: "iceTransportPolicy") // Relay / All
        configuration.setValue(2, forKey: "bundlePolicy") // Max bundle
        configuration.setValue(1, forKey: "rtcpMuxPolicy") // Require RTCP mux
        configuration.setValue(0, forKey: "continualGatheringPolicy") // Gather once
        configuration.setValue(0, forKey: "iceCandidatePoolSize")
        let constraints = ObjCRuntime.mediaConstraints(mandatory: nil, optional: nil)
        let nextObserver = NotrusCallPeerObserver { [weak self] status in
            self?.handlePeerStatus(status)
        }
        guard let peerConnection = ObjCRuntime.peerConnection(
            factory,
            configuration: configuration,
            constraints: constraints,
            delegate: nextObserver
        ) else {
            throw RelayClientError.requestFailed("macOS WebRTC peer connection could not be created for call \(callId).")
        }
        observer = nextObserver
        self.peerConnection = peerConnection
        peerCertificate = certificate
        return peerConnection
    }

    private func iceServers(_ iceConfig: RelayIceServerConfig?) -> [NSObject] {
        (iceConfig?.iceServers ?? []).compactMap { server in
            guard !server.urls.isEmpty else { return nil }
            return ObjCRuntime.iceServer(
                urls: server.urls,
                username: server.username ?? "",
                credential: server.credential ?? ""
            )
        }
    }

    private func forceTurnOnly(_ iceConfig: RelayIceServerConfig?) -> Bool {
        iceConfig?.routingMode?.lowercased() == "turn-only"
    }

    private static func makeObject(className: String) -> NSObject? {
        guard let cls = NSClassFromString(className) as? NSObject.Type else {
            return nil
        }
        return cls.init()
    }

    private static func sessionDescription(from description: NotrusCallMediaDescription) throws -> NSObject {
        guard let object = ObjCRuntime.sessionDescription(
            type: description.type.lowercased() == "answer" ? 2 : 0,
            sdp: description.sdp
        ) else {
            throw RelayClientError.requestFailed("macOS WebRTC session description could not be created.")
        }
        return object
    }

    private static func iceCandidate(from candidate: NotrusCallIceCandidate) -> NSObject? {
        ObjCRuntime.iceCandidate(
            sdp: candidate.sdp,
            sdpMLineIndex: candidate.sdpMLineIndex,
            sdpMid: candidate.sdpMid
        )
    }

    private static func mediaDescription(
        from description: NSObject,
        iceCandidates: [NotrusCallIceCandidate],
        forceTurnOnly: Bool
    ) -> NotrusCallMediaDescription {
        let sdp = description.value(forKey: "sdp") as? String ?? ""
        let typeValue = description.value(forKey: "type") as? Int ?? 0
        return NotrusCallMediaDescription(
            type: typeValue == 2 ? "answer" : "offer",
            sdp: sdp,
            iceCandidates: iceCandidates,
            iceCandidatePolicy: forceTurnOnly ? "relay-only" : "all-candidates",
            ringRtcCallId: nil,
            ringRtcPayload: nil,
            ringRtcIceCandidates: [],
            ringRtcRemoteDeviceId: 1
        )
    }
}

private final class NotrusAudioCaptureSink: NSObject, AVCaptureAudioDataOutputSampleBufferDelegate {
    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {}
}

private final class NotrusCallPeerObserver: NSObject {
    private var gatheringContinuation: CheckedContinuation<Void, Never>?
    private let statusHandler: (String) -> Void
    private(set) var localCandidates: [NotrusCallIceCandidate] = []
    private var remoteReceivers: [NSObject] = []
    private var remoteStreams: [NSObject] = []
    private var remoteTracks: [NSObject] = []

    init(statusHandler: @escaping (String) -> Void = { _ in }) {
        self.statusHandler = statusHandler
    }

    func waitForIceGathering(timeoutNanoseconds: UInt64) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { [weak self] in
                await withCheckedContinuation { continuation in
                    self?.gatheringContinuation = continuation
                }
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: timeoutNanoseconds)
            }
            await group.next()
            group.cancelAll()
            finishIceGathering()
        }
    }

    private func finishIceGathering() {
        let continuation = gatheringContinuation
        gatheringContinuation = nil
        continuation?.resume()
    }

    @objc(peerConnection:didChangeSignalingState:)
    func peerConnection(_ peerConnection: AnyObject, didChangeSignalingState stateChanged: Int) {}

    @objc(peerConnection:didAddStream:)
    func peerConnection(_ peerConnection: AnyObject, didAdd stream: AnyObject) {
        if let stream = stream as? NSObject {
            remoteStreams.append(stream)
        }
        statusHandler("Remote media stream received.")
    }

    @objc(peerConnection:didRemoveStream:)
    func peerConnection(_ peerConnection: AnyObject, didRemove stream: AnyObject) {
        if let stream = stream as? NSObject {
            remoteStreams.removeAll { $0 === stream }
        }
        statusHandler("Remote media stream removed.")
    }

    @objc(peerConnectionShouldNegotiate:)
    func peerConnectionShouldNegotiate(_ peerConnection: AnyObject) {}

    @objc(peerConnection:didChangeIceConnectionState:)
    func peerConnection(_ peerConnection: AnyObject, didChangeIceConnectionState newState: Int) {
        statusHandler(Self.iceConnectionStatus(newState))
    }

    @objc(peerConnection:didChangeIceGatheringState:)
    func peerConnection(_ peerConnection: AnyObject, didChangeIceGatheringState newState: Int) {
        statusHandler(Self.iceGatheringStatus(newState))
        if newState == 2 {
            finishIceGathering()
        }
    }

    @objc(peerConnection:didGenerateIceCandidate:)
    func peerConnection(_ peerConnection: AnyObject, didGenerateIceCandidate candidate: AnyObject) {
        localCandidates.append(
            NotrusCallIceCandidate(
                sdpMid: candidate.value(forKey: "sdpMid") as? String,
                sdpMLineIndex: Int32(candidate.value(forKey: "sdpMLineIndex") as? Int ?? 0),
                sdp: candidate.value(forKey: "sdp") as? String ?? ""
            )
        )
    }

    @objc(peerConnection:didRemoveIceCandidates:)
    func peerConnection(_ peerConnection: AnyObject, didRemoveIceCandidates candidates: [AnyObject]) {}

    @objc(peerConnection:didOpenDataChannel:)
    func peerConnection(_ peerConnection: AnyObject, didOpenDataChannel dataChannel: AnyObject) {}

    @objc(peerConnection:didChangeConnectionState:)
    func peerConnection(_ peerConnection: AnyObject, didChangeConnectionState newState: Int) {
        statusHandler(Self.peerConnectionStatus(newState))
    }

    @objc(peerConnection:didStartReceivingOnTransceiver:)
    func peerConnection(_ peerConnection: AnyObject, didStartReceivingOnTransceiver transceiver: AnyObject) {
        statusHandler("Remote WebRTC audio started receiving.")
    }

    @objc(peerConnection:didAddReceiver:streams:)
    func peerConnection(_ peerConnection: AnyObject, didAddReceiver receiver: AnyObject, streams: [AnyObject]) {
        if let receiver = receiver as? NSObject {
            remoteReceivers.append(receiver)
            if let track = receiver.value(forKey: "track") as? NSObject {
                remoteTracks.append(track)
                statusHandler("Remote \(track.value(forKey: "kind") as? String ?? "media") track received.")
            } else {
                statusHandler("Remote WebRTC receiver created.")
            }
        }
        remoteStreams.append(contentsOf: streams.compactMap { $0 as? NSObject })
    }

    @objc(peerConnection:didRemoveReceiver:)
    func peerConnection(_ peerConnection: AnyObject, didRemoveReceiver receiver: AnyObject) {
        if let receiver = receiver as? NSObject {
            remoteReceivers.removeAll { $0 === receiver }
        }
        statusHandler("Remote WebRTC receiver removed.")
    }

    @objc(peerConnection:didFailToGatherIceCandidate:)
    func peerConnection(_ peerConnection: AnyObject, didFailToGatherIceCandidate event: AnyObject) {
        statusHandler("ICE candidate gathering failed.")
    }

    private static func iceConnectionStatus(_ state: Int) -> String {
        switch state {
        case 1: return "ICE checking media route."
        case 2: return "ICE connected; encrypted media route is live."
        case 3: return "ICE completed; encrypted media route is live."
        case 4: return "ICE media route failed."
        case 5: return "ICE media route disconnected."
        case 6: return "ICE media route closed."
        default: return "ICE media route starting."
        }
    }

    private static func iceGatheringStatus(_ state: Int) -> String {
        switch state {
        case 1: return "Gathering network candidates for audio."
        case 2: return "Network candidates ready for audio."
        default: return "Preparing network candidates for audio."
        }
    }

    private static func peerConnectionStatus(_ state: Int) -> String {
        switch state {
        case 1: return "WebRTC media connection is connecting."
        case 2: return "WebRTC media connection is connected."
        case 3: return "WebRTC media connection disconnected."
        case 4: return "WebRTC media connection failed."
        case 5: return "WebRTC media connection closed."
        default: return "WebRTC media connection starting."
        }
    }
}

private enum ObjCRuntime {
    private typealias MsgAlloc = @convention(c) (AnyClass, Selector) -> NSObject
    private typealias MsgVoid0 = @convention(c) (NSObject, Selector) -> Void
    private typealias MsgInitConstraints = @convention(c) (NSObject, Selector, NSDictionary?, NSDictionary?) -> NSObject?
    private typealias MsgInitIceServer = @convention(c) (NSObject, Selector, NSArray, NSString?, NSString?) -> NSObject?
    private typealias MsgInitSessionDescription = @convention(c) (NSObject, Selector, Int, NSString) -> NSObject?
    private typealias MsgInitIceCandidate = @convention(c) (NSObject, Selector, NSString, Int32, NSString?) -> NSObject?
    private typealias MsgAudioSource = @convention(c) (NSObject, Selector, NSObject?) -> NSObject?
    private typealias MsgAudioTrack = @convention(c) (NSObject, Selector, NSObject, NSString) -> NSObject?
    private typealias MsgPeerConnection = @convention(c) (NSObject, Selector, NSObject, NSObject?, NSObject) -> NSObject?
    private typealias MsgAddTrack = @convention(c) (NSObject, Selector, NSObject, NSArray) -> NSObject?
    private typealias MsgGenerateCertificate = @convention(c) (AnyClass, Selector, NSDictionary?) -> NSObject?
    private typealias MsgCreateSessionDescription = @convention(c) (NSObject, Selector, NSObject?, @escaping NotrusObjCSessionBlock) -> Void
    private typealias MsgSetSessionDescription = @convention(c) (NSObject, Selector, NSObject, @escaping NotrusObjCSetBlock) -> Void
    private typealias MsgAddIceCandidate = @convention(c) (NSObject, Selector, NSObject, @escaping NotrusObjCIceBlock) -> Void

    static func sendVoid(_ receiver: NSObject, selector: Selector) {
        notrusObjCMessage(MsgVoid0.self)(receiver, selector)
    }

    static func generateCertificate() -> NSObject? {
        guard let cls = NSClassFromString("RTCCertificate") else { return nil }
        return notrusObjCMessage(MsgGenerateCertificate.self)(
            cls,
            NSSelectorFromString("generateCertificateWithParams:"),
            ["name": "ECDSA"] as NSDictionary
        )
    }

    static func mediaConstraints(mandatory: [String: String]?, optional: [String: String]?) -> NSObject? {
        guard let cls = NSClassFromString("RTCMediaConstraints") as? NSObject.Type else { return nil }
        let allocated = notrusObjCMessage(MsgAlloc.self)(cls, NSSelectorFromString("alloc"))
        return notrusObjCMessage(MsgInitConstraints.self)(
            allocated,
            NSSelectorFromString("initWithMandatoryConstraints:optionalConstraints:"),
            mandatory as NSDictionary?,
            optional as NSDictionary?
        )
    }

    static func iceServer(urls: [String], username: String, credential: String) -> NSObject? {
        guard let cls = NSClassFromString("RTCIceServer") as? NSObject.Type else { return nil }
        let allocated = notrusObjCMessage(MsgAlloc.self)(cls, NSSelectorFromString("alloc"))
        return notrusObjCMessage(MsgInitIceServer.self)(
            allocated,
            NSSelectorFromString("initWithURLStrings:username:credential:"),
            urls as NSArray,
            username as NSString,
            credential as NSString
        )
    }

    static func sessionDescription(type: Int, sdp: String) -> NSObject? {
        guard let cls = NSClassFromString("RTCSessionDescription") as? NSObject.Type else { return nil }
        let allocated = notrusObjCMessage(MsgAlloc.self)(cls, NSSelectorFromString("alloc"))
        return notrusObjCMessage(MsgInitSessionDescription.self)(
            allocated,
            NSSelectorFromString("initWithType:sdp:"),
            type,
            sdp as NSString
        )
    }

    static func iceCandidate(sdp: String, sdpMLineIndex: Int32, sdpMid: String?) -> NSObject? {
        guard let cls = NSClassFromString("RTCIceCandidate") as? NSObject.Type else { return nil }
        let allocated = notrusObjCMessage(MsgAlloc.self)(cls, NSSelectorFromString("alloc"))
        return notrusObjCMessage(MsgInitIceCandidate.self)(
            allocated,
            NSSelectorFromString("initWithSdp:sdpMLineIndex:sdpMid:"),
            sdp as NSString,
            sdpMLineIndex,
            sdpMid as NSString?
        )
    }

    static func audioSource(_ factory: NSObject, constraints: NSObject?) -> NSObject? {
        notrusObjCMessage(MsgAudioSource.self)(
            factory,
            NSSelectorFromString("audioSourceWithConstraints:"),
            constraints
        )
    }

    static func audioTrack(_ factory: NSObject, source: NSObject, trackId: String) -> NSObject? {
        notrusObjCMessage(MsgAudioTrack.self)(
            factory,
            NSSelectorFromString("audioTrackWithSource:trackId:"),
            source,
            trackId as NSString
        )
    }

    static func peerConnection(
        _ factory: NSObject,
        configuration: NSObject,
        constraints: NSObject?,
        delegate: NSObject
    ) -> NSObject? {
        notrusObjCMessage(MsgPeerConnection.self)(
            factory,
            NSSelectorFromString("peerConnectionWithConfiguration:constraints:delegate:"),
            configuration,
            constraints,
            delegate
        )
    }

    static func sendAddTrack(_ peerConnection: NSObject, track: NSObject, streamIds: [String]) {
        _ = notrusObjCMessage(MsgAddTrack.self)(
            peerConnection,
            NSSelectorFromString("addTrack:streamIds:"),
            track,
            streamIds as NSArray
        )
    }

    static func createSessionDescription(_ peerConnection: NSObject, offer: Bool) async throws -> NSObject {
        let constraints = mediaConstraints(
            mandatory: ["OfferToReceiveAudio": "true"],
            optional: nil
        )
        return try await withCheckedThrowingContinuation { continuation in
            let block: NotrusObjCSessionBlock = { description, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let description {
                    continuation.resume(returning: description)
                } else {
                    continuation.resume(throwing: RelayClientError.requestFailed("macOS WebRTC returned no session description."))
                }
            }
            notrusObjCMessage(MsgCreateSessionDescription.self)(
                peerConnection,
                NSSelectorFromString(offer ? "offerForConstraints:completionHandler:" : "answerForConstraints:completionHandler:"),
                constraints,
                block
            )
        }
    }

    static func setSessionDescription(_ peerConnection: NSObject, description: NSObject, local: Bool) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let block: NotrusObjCSetBlock = { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
            notrusObjCMessage(MsgSetSessionDescription.self)(
                peerConnection,
                NSSelectorFromString(local ? "setLocalDescription:completionHandler:" : "setRemoteDescription:completionHandler:"),
                description,
                block
            )
        }
    }

    static func addIceCandidate(_ peerConnection: NSObject, candidate: NSObject) async {
        await withCheckedContinuation { continuation in
            let block: NotrusObjCIceBlock = { _ in
                continuation.resume()
            }
            notrusObjCMessage(MsgAddIceCandidate.self)(
                peerConnection,
                NSSelectorFromString("addIceCandidate:completionHandler:"),
                candidate,
                block
            )
        }
    }
}
