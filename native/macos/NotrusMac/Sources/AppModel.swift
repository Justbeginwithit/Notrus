import CryptoKit
import AVFoundation
import AppKit
import Foundation
import SwiftUI
import UniformTypeIdentifiers
import UserNotifications

private struct PreparedThreadCreation {
    let request: ThreadCreateRequest
    let localThreadRecord: ThreadStoreRecord?
    let protocolName: String
    let threadId: String
    let updatedIdentity: LocalIdentity?
}

private extension String {
    var isRingRtcTransportKind: Bool {
        self == "call-offer" ||
            self == "call-answer" ||
            self == "call-ice-candidate" ||
            self == "call-opaque"
    }
}

private struct PendingAttachmentChunkUpload {
    let attachmentId: String
    let chunkFiles: [SealedAttachmentChunkFile]
    let initialMailboxHandle: String
    let initialDeliveryCapability: String
    let tempDirectory: URL
    let threadId: String
}

private struct StandardsMlsFanoutRecipient: Codable {
    let messageKind: String
    let toUserId: String
    let wireMessage: String
}

private struct StandardsMlsFanoutEnvelope: Codable {
    let format: String
    let senderId: String
    let version: Int
    let recipients: [StandardsMlsFanoutRecipient]
}

private enum PrivacyDelayKind {
    case sync
    case interactive
    case delivery
}

enum MacNotificationContentVisibility: String, CaseIterable, Identifiable {
    case hidden
    case senderOnly
    case fullPreview

    var id: String { rawValue }

    var title: String {
        switch self {
        case .hidden: return "Hidden"
        case .senderOnly: return "Show sender"
        case .fullPreview: return "Show sender and preview"
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    private static let defaultLocalRelayOrigin = "http://127.0.0.1:3000"
    private static let defaultRemoteRelayOrigin = {
        let configured = ProcessInfo.processInfo.environment["NOTRUS_DEFAULT_RELAY_ORIGIN"]?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let configured, !configured.isEmpty {
            return configured
        }
        return "https://relay.notrus.cloud"
    }()
    private static let resettableTransparencyWarnings: Set<String> = [
        "This relay presented a transparency history that does not include the head previously pinned on this Mac.",
        "This relay changed its transparency signing key for the Mac key directory.",
    ]
    private static let mlsFanoutCiphersuite = "MLS-compat-signal-fanout-v1"
    private static let mlsFanoutEnvelopeFormat = "notrus-mls-signal-fanout-v1"
    private static let mlsFanoutGroupPrefix = "fanout-signal:"
    private static let maxGroupMembers = 32
    private static let normalModeLiveSyncDebounceNs: UInt64 = 85_000_000
    private static let privacyModeLiveSyncDebounceNs: UInt64 = 360_000_000
    private static let backgroundSecurityRefreshInterval: TimeInterval = 45
    private static let callSignalingOnlyMediaStatus =
        "Encrypted call signaling is active. Native voice media negotiation is ready."

    @Published var relayOrigin: String
    @Published var witnessOriginsText: String
    @Published var privacyModeEnabled: Bool
    @Published var sendReadReceiptsToOthers: Bool
    @Published var showReadReceiptsFromOthers: Bool
    @Published var macNotificationsEnabled: Bool
    @Published var macNotificationContentVisibility: MacNotificationContentVisibility
    @Published var macNotificationGroupPreviewEnabled: Bool
    @Published var callsEnabled: Bool
    @Published var callsContactsOnly: Bool
    @Published var callsVerifiedOnly: Bool
    @Published var callsForceTurnInPrivacyMode: Bool
    @Published var activeCall: ActiveCallState?
    @Published var microphonePermissionStatus = "unknown"
    @Published var callRingtoneEnabled: Bool
    @Published var hapticFeedbackEnabled: Bool
    @Published var contactSecurityState = ContactSecurityState(version: 1, contacts: [:], events: [])
    @Published var localProfiles: [LocalIdentity] = []
    @Published var localDeviceInventory = LocalDeviceInventory.empty
    @Published var localVaultLocked = false
    @Published var currentIdentity: LocalIdentity?
    @Published var currentUser: RelayUser?
    @Published var linkedDeviceEvents: [RelayDeviceEvent] = []
    @Published var linkedDevices: [RelayLinkedDevice] = []
    @Published var users: [RelayUser] = []
    @Published var threads: [ConversationThread] = []
    @Published var archivedThreads: [ConversationThread] = []
    @Published var selectedThreadID: String? {
        didSet {
            if oldValue != selectedThreadID {
                draftText = ""
                pendingAttachments = []
            }
            UserDefaults.standard.set(selectedThreadID, forKey: selectedThreadKey)
            Task { @MainActor [weak self] in
                await self?.sendReadReceiptForSelectedThread()
            }
        }
    }
    @Published var draftText = ""
    @Published var pendingAttachments: [LocalAttachmentDraft] = []
    @Published var composeTitle = ""
    @Published var composeSelection: Set<String> = []
    @Published var directorySearchQuery = ""
    @Published var directorySearchResults: [RelayUser] = []
    @Published var composePresented = false
    @Published var accountCenterPresented = false
    @Published var onboardingDisplayName = ""
    @Published var onboardingUsername = ""
    @Published var isBusy = false
    @Published var blockingBusyMessage: String?
    @Published var statusMessage = "Native macOS client ready."
    @Published var errorMessage: String?
    @Published var relayProtocolPolicy: ProtocolPolicySummary?
    @Published var relayHealthStatus: RelayHealth?
    @Published var transparency = TransparencyVerificationResult.empty
    @Published var integrityReport: ClientIntegrityReport?
    @Published var liveSyncStatus = "Live sync not connected."
    @Published var lastSuccessfulSyncAt: String?

    private let deviceSecretStore: DeviceSecretStore
    private let identityStore: IdentityStore
    private let securityStateStore: SecurityStateStore
    private let threadStateStore: ThreadStateStore
    private let relayOriginKey = "NotrusMac.relayOrigin"
    private let witnessOriginsKey = "NotrusMac.witnessOrigins"
    private let privacyModeKey = "NotrusMac.privacyModeEnabled"
    private let readReceiptsKey = "NotrusMac.sendReadReceiptsToOthers"
    private let showReadReceiptsKey = "NotrusMac.showReadReceiptsFromOthers"
    private let macNotificationsEnabledKey = "NotrusMac.notificationsEnabled"
    private let macNotificationContentVisibilityKey = "NotrusMac.notificationContentVisibility"
    private let macNotificationGroupPreviewEnabledKey = "NotrusMac.notificationGroupPreviewEnabled"
    private let callsEnabledKey = "NotrusMac.callsEnabled"
    private let callsContactsOnlyKey = "NotrusMac.callsContactsOnly"
    private let callsVerifiedOnlyKey = "NotrusMac.callsVerifiedOnly"
    private let callsForceTurnInPrivacyModeKey = "NotrusMac.callsForceTurnInPrivacyMode"
    private let callRingtoneEnabledKey = "NotrusMac.callRingtoneEnabled"
    private let hapticFeedbackKey = "NotrusMac.hapticFeedbackEnabled"
    private let selectedThreadKey = "NotrusMac.selectedThreadID"
    private let locallyClosedCallIdsKey = "NotrusMac.locallyClosedCallIds"
    private let groupEpochRotationInterval = 12
    private let configuredProtocolPolicy = ProtocolPolicyMode(
        rawValue: ProcessInfo.processInfo.environment["NOTRUS_PROTOCOL_POLICY"] ?? ""
    ) ?? .requireStandards

    private var threadRecords: [String: ThreadStoreRecord] = [:]
    private var transparencyPins: [String: String]
    private var transparencySignerPins: [String: String]
    private var appInstanceId: String?
    private var currentDeviceDescriptor: DeviceDescriptor?

    private func publishIfChanged<Value: Equatable>(
        _ keyPath: ReferenceWritableKeyPath<AppModel, Value>,
        _ value: Value
    ) {
        if self[keyPath: keyPath] != value {
            self[keyPath: keyPath] = value
        }
    }
    private var relaySession: RelaySession?
    private var lastSentReadReceiptByThread: [String: String] = [:]
    private var cachedRelayHealth: RelayHealth?
    private var cachedRelayHealthOrigin: String?
    private var bootstrapStarted = false
    private var liveEventsTask: Task<Void, Never>?
    private var liveEventsSessionToken: String?
    private var liveEventsOrigin: String?
    private var liveEventsConnected = false
    private var liveSyncDebounceTask: Task<Void, Never>?
    private var livePollingTask: Task<Void, Never>?
    private var livePollingSessionToken: String?
    private var livePollingOrigin: String?
    private var liveSyncInFlight = false
    private var liveSyncNeedsFollowUp = false
    private var backgroundSecurityRefreshTask: Task<Void, Never>?
    private var lastBackgroundSecurityRefreshAt: Date?
    private var callTimeoutTask: Task<Void, Never>?
    private var callCueTask: Task<Void, Never>?
    private let callMediaEngine = NotrusCallMediaEngine()
    private var locallyClosedCallIds: Set<String>
    private var processedCallTransportEventIds: Set<String> = []
    private var liveCallDeliveryActivity: NSObjectProtocol?
    private var macAppActive = true
    private var notificationKnownMessageIdsByThread: [String: Set<String>] = [:]
    private var notificationStatePrimed = false

    init(
        deviceSecretStore: DeviceSecretStore = DeviceSecretStore(),
        identityStore: IdentityStore? = nil,
        securityStateStore: SecurityStateStore? = nil,
        threadStateStore: ThreadStateStore? = nil
    ) {
        self.deviceSecretStore = deviceSecretStore
        self.identityStore = identityStore ?? IdentityStore(deviceSecretStore: deviceSecretStore)
        self.securityStateStore = securityStateStore ?? SecurityStateStore(deviceSecretStore: deviceSecretStore)
        self.threadStateStore = threadStateStore ?? ThreadStateStore(deviceSecretStore: deviceSecretStore)
        self.relayOrigin = Self.bootstrapRelayOrigin(UserDefaults.standard.string(forKey: "NotrusMac.relayOrigin"))
        self.witnessOriginsText = UserDefaults.standard.string(forKey: witnessOriginsKey) ?? ""
        self.privacyModeEnabled = UserDefaults.standard.bool(forKey: privacyModeKey)
        self.sendReadReceiptsToOthers = UserDefaults.standard.object(forKey: readReceiptsKey) as? Bool ?? true
        self.showReadReceiptsFromOthers = UserDefaults.standard.object(forKey: showReadReceiptsKey) as? Bool ?? true
        self.macNotificationsEnabled = UserDefaults.standard.object(forKey: macNotificationsEnabledKey) as? Bool ?? true
        self.macNotificationContentVisibility = MacNotificationContentVisibility(
            rawValue: UserDefaults.standard.string(forKey: macNotificationContentVisibilityKey) ?? ""
        ) ?? .hidden
        self.macNotificationGroupPreviewEnabled = UserDefaults.standard.bool(forKey: macNotificationGroupPreviewEnabledKey)
        self.callsEnabled = UserDefaults.standard.object(forKey: callsEnabledKey) as? Bool ?? false
        self.callsContactsOnly = UserDefaults.standard.object(forKey: callsContactsOnlyKey) as? Bool ?? true
        self.callsVerifiedOnly = UserDefaults.standard.object(forKey: callsVerifiedOnlyKey) as? Bool ?? false
        self.callsForceTurnInPrivacyMode = UserDefaults.standard.object(forKey: callsForceTurnInPrivacyModeKey) as? Bool ?? true
        self.callRingtoneEnabled = UserDefaults.standard.object(forKey: callRingtoneEnabledKey) as? Bool ?? true
        self.hapticFeedbackEnabled = UserDefaults.standard.object(forKey: hapticFeedbackKey) as? Bool ?? true
        self.selectedThreadID = UserDefaults.standard.string(forKey: selectedThreadKey)
        self.locallyClosedCallIds = Set(UserDefaults.standard.stringArray(forKey: locallyClosedCallIdsKey) ?? [])
        self.transparencyPins = Self.loadPinnedHeads()
        self.transparencySignerPins = Self.loadPinnedSignerKeys()
        callMediaEngine.statusHandler = { [weak self] status in
            Task { @MainActor [weak self] in
                guard let self, let call = self.activeCall else { return }
                self.activeCall = call.copy(mediaStatus: status)
            }
        }
        refreshLocalDeviceInventory()
        refreshMicrophonePermissionStatus()
    }

    var contacts: [RelayUser] {
        users.filter { $0.id != currentIdentity?.id && !isContactLocallyDeleted($0.id) }
    }

    var visibleContactRecords: [ContactTrustRecord] {
        contactSecurityState.contacts.values
            .filter { $0.deletedAt == nil }
            .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    var composeCandidates: [RelayUser] {
        let merged = (contacts + directorySearchResults).reduce(into: [String: RelayUser]()) { partial, user in
            partial[user.id] = user
        }
        let candidates = merged.values
            .filter { !isContactBlocked($0.id) }
            .sorted {
                if ($0.mlsKeyPackage != nil) != ($1.mlsKeyPackage != nil) {
                    return $0.mlsKeyPackage != nil
                }
                return $0.username < $1.username
            }
        let query = directorySearchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            return candidates
        }
        return candidates.filter { matchesDirectoryQuery($0, query: query) }
    }

    var hasProfiles: Bool {
        !localProfiles.isEmpty
    }

    var selectedThread: ConversationThread? {
        (threads + archivedThreads).first(where: { $0.id == selectedThreadID })
    }

    func isThreadArchived(_ threadId: String) -> Bool {
        isArchived(threadRecords[threadId])
    }

    func isThreadMuted(_ threadId: String) -> Bool {
        threadRecords[threadId]?.mutedAt != nil
    }

    private func isLocallyDeleted(_ record: ThreadStoreRecord?) -> Bool {
        record?.purgedAt != nil
    }

    private func isArchived(_ record: ThreadStoreRecord?) -> Bool {
        record?.hiddenAt != nil && record?.purgedAt == nil
    }

    func readReceiptSummary(for message: DecryptedMessage, in thread: ConversationThread) -> String? {
        guard showReadReceiptsFromOthers else {
            return nil
        }
        guard message.senderId == currentIdentity?.id else {
            return nil
        }
        let orderedMessageIds = thread.rawThread.messages.map(\.id)
        guard let messageIndex = orderedMessageIds.firstIndex(of: message.id) else {
            return nil
        }
        let indexByMessageId = orderedMessageIds.enumerated().reduce(into: [String: Int]()) { partial, entry in
            partial[entry.element] = entry.offset
        }
        let readers = (thread.rawThread.readReceipts ?? [])
            .filter { $0.userId != currentIdentity?.id }
            .filter { receipt in
                guard let readIndex = indexByMessageId[receipt.lastReadMessageId] else {
                    return false
                }
                return readIndex >= messageIndex
            }
            .compactMap { receipt in
                thread.participants.first(where: { $0.id == receipt.userId })?.displayName
            }
            .sorted()
        guard !readers.isEmpty else {
            return nil
        }
        if readers.count == 1, let reader = readers.first {
            return "Read by \(reader)"
        }
        return "Read by \(readers.count) people"
    }

    func deliveryReceiptSummary(for message: DecryptedMessage, in thread: ConversationThread) -> String? {
        guard message.senderId == currentIdentity?.id else {
            return nil
        }
        let orderedMessageIds = thread.rawThread.messages.map(\.id)
        guard let messageIndex = orderedMessageIds.firstIndex(of: message.id) else {
            return nil
        }
        let indexByMessageId = orderedMessageIds.enumerated().reduce(into: [String: Int]()) { partial, entry in
            partial[entry.element] = entry.offset
        }
        let deliveredTo = (thread.rawThread.deliveryReceipts ?? [])
            .filter { $0.userId != currentIdentity?.id }
            .filter { receipt in
                guard let deliveredIndex = indexByMessageId[receipt.lastDeliveredMessageId] else {
                    return false
                }
                return deliveredIndex >= messageIndex
            }
            .compactMap { receipt in
                thread.participants.first(where: { $0.id == receipt.userId })?.displayName
            }
            .sorted()
        guard !deliveredTo.isEmpty else {
            return nil
        }
        if deliveredTo.count == 1, let recipient = deliveredTo.first {
            return "Delivered to \(recipient)"
        }
        return "Delivered to \(deliveredTo.count) people"
    }

    func messageInfoText(for message: DecryptedMessage, in thread: ConversationThread) -> String {
        var lines = ["Sent: \(message.createdAt)"]
        if message.senderId == currentIdentity?.id {
            let orderedMessageIds = thread.rawThread.messages.map(\.id)
            let messageIndex = orderedMessageIds.firstIndex(of: message.id) ?? -1
            let indexByMessageId = orderedMessageIds.enumerated().reduce(into: [String: Int]()) { partial, entry in
                partial[entry.element] = entry.offset
            }
            let recipients = thread.participants
                .filter { $0.id != currentIdentity?.id }
                .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
            let deliveredByUserId = (thread.rawThread.deliveryReceipts ?? [])
                .filter { receipt in
                    (indexByMessageId[receipt.lastDeliveredMessageId] ?? -1) >= messageIndex
                }
                .reduce(into: [String: RelayDeliveryReceipt]()) { partial, receipt in
                    partial[receipt.userId] = receipt
                }
            let readByUserId = (thread.rawThread.readReceipts ?? [])
                .filter { receipt in
                    (indexByMessageId[receipt.lastReadMessageId] ?? -1) >= messageIndex
                }
                .reduce(into: [String: RelayReadReceipt]()) { partial, receipt in
                    partial[receipt.userId] = receipt
                }
            func deliveredLabels() -> String {
                let labels = recipients.compactMap { recipient in
                    deliveredByUserId[recipient.id].map { "\(recipient.displayName) — \($0.deliveredAt)" }
                }
                return labels.isEmpty ? "None yet" : labels.joined(separator: ", ")
            }
            func readLabels() -> String {
                let labels = recipients.compactMap { recipient in
                    readByUserId[recipient.id].map { "\(recipient.displayName) — \($0.readAt)" }
                }
                return labels.isEmpty ? "None yet" : labels.joined(separator: ", ")
            }
            func missingNames(for ids: Set<String>) -> String {
                let names = recipients.filter { !ids.contains($0.id) }.map(\.displayName)
                return names.isEmpty ? "None" : names.joined(separator: ", ")
            }
            lines.append("Delivered to: \(deliveredLabels())")
            if showReadReceiptsFromOthers {
                lines.append("Read by: \(readLabels())")
            } else {
                lines.append("Read by: hidden on this Mac")
            }
            lines.append("Not delivered yet: \(missingNames(for: Set(deliveredByUserId.keys)))")
            lines.append("Failed: None reported")
        } else {
            lines.append("Delivered: stored on this Mac after sync")
            lines.append(showReadReceiptsFromOthers ? "Read: local to this Mac" : "Read: hidden on this Mac")
        }
        if message.status != "ok" {
            lines.append("State: \(message.status)")
        }
        return lines.joined(separator: "\n")
    }

    var canSendMessage: Bool {
        (!draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !pendingAttachments.isEmpty) &&
        selectedThread?.supported == true &&
        selectedThreadContainsBlockedContact == false &&
        selectedThreadRequiresReverification == false &&
        (selectedThread.map { !isProtocolBlocked($0.rawThread.protocolField ?? "static-room-v1") } ?? false)
    }

    var activeSecurityEvents: [ContactSecurityEvent] {
        contactSecurityState.events
            .filter { $0.dismissedAt == nil }
            .sorted { $0.createdAt > $1.createdAt }
    }

    var hasPendingSecurityActions: Bool {
        activeSecurityEvents.contains(where: \.requiresAction)
    }

    var selectedThreadRequiresReverification: Bool {
        guard let thread = selectedThread, let identity = currentIdentity else {
            return false
        }
        return thread.participants
            .filter { $0.id != identity.id }
            .contains { contactSecurityState.contacts[$0.id]?.status == .changed }
    }

    var selectedThreadContainsBlockedContact: Bool {
        guard let thread = selectedThread, let identity = currentIdentity else {
            return false
        }
        return thread.participants
            .filter { $0.id != identity.id }
            .contains { isContactBlocked($0.id) }
    }

    var effectiveProtocolPolicy: ProtocolPolicyMode {
        relayProtocolPolicy?.mode ?? configuredProtocolPolicy
    }

    var protocolProgramSummary: ProtocolPolicySummary {
        relayProtocolPolicy ?? NotrusProtocolCatalog.summary(for: configuredProtocolPolicy)
    }

    var composeProtocolPreview: String {
        guard currentIdentity != nil else {
            return "Unavailable"
        }

        let participantCount = composeSelection.count + 1
        if composeSelection.isEmpty {
            return "Choose at least one contact"
        }

        return NotrusProtocolCatalog.spec(for: NotrusProtocolCatalog.chooseProtocol(participantCount: participantCount)).label
    }

    var composeProtocolNote: String {
        let participantCount = composeSelection.count + 1
        if composeSelection.isEmpty {
            return protocolProgramSummary.note
        }
        if participantCount > Self.maxGroupMembers {
            return "Groups currently support up to \(Self.maxGroupMembers) members. Larger groups are not supported yet because encryption, receipt, and sync state become heavier."
        }

        let protocolName = NotrusProtocolCatalog.chooseProtocol(participantCount: participantCount)
        let spec = NotrusProtocolCatalog.spec(for: protocolName)
        if isProtocolBlocked(protocolName) {
            return "\(spec.label) is blocked by the active standards policy. Notrus still needs a real PQXDH/Double Ratchet 1:1 path and RFC 9420 MLS groups before this mode can create conversations."
        }

        return spec.note
    }

    var composeProtocolBlocked: Bool {
        let participantCount = composeSelection.count + 1
        guard participantCount >= 2 else {
            return false
        }
        if participantCount > Self.maxGroupMembers {
            return true
        }
        return isProtocolBlocked(NotrusProtocolCatalog.chooseProtocol(participantCount: participantCount))
    }

    var composeSelectedContacts: [RelayUser] {
        composeCandidates.filter { composeSelection.contains($0.id) }
    }

    var composeMlsIneligibleContacts: [RelayUser] {
        guard composeSelection.count + 1 >= 3 else {
            return []
        }
        return composeSelectedContacts.filter { $0.mlsKeyPackage == nil }
    }

    var composeSelectionWarning: String? {
        if composeSelection.isEmpty {
            return nil
        }
        if composeSelection.count + 1 > Self.maxGroupMembers {
            return "Groups currently support up to \(Self.maxGroupMembers) members. Remove some contacts before creating this group."
        }
        if !composeMlsIneligibleContacts.isEmpty {
            let names = composeMlsIneligibleContacts.map(\.displayName).joined(separator: ", ")
            return "Some selected contacts (\(names)) have no native MLS key package, so this Mac will use compatible Signal fanout transport inside the standards group thread."
        }
        return nil
    }

    var canCreateComposedThread: Bool {
        !composeSelection.isEmpty &&
            composeSelection.count + 1 <= Self.maxGroupMembers &&
            !composeProtocolBlocked
    }

    var protocolBannerTone: StatusStrip.Tone {
        effectiveProtocolPolicy == .requireStandards ? .warning : .neutral
    }

    func isProtocolBlocked(_ protocolName: String) -> Bool {
        !NotrusProtocolCatalog.allowed(protocolName, under: effectiveProtocolPolicy)
    }

    var witnessOrigins: [String] {
        witnessOriginsText
            .split(whereSeparator: { $0 == "," || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private var currentRelayClient: RelayClient {
        RelayClient(
            origin: relayOrigin,
            integrityReport: integrityReport,
            appInstanceId: appInstanceId,
            deviceDescriptor: currentDeviceDescriptor,
            sessionToken: relaySession?.token
        )
    }

    private func cacheRelayHealth(_ health: RelayHealth, for origin: String) {
        cachedRelayHealth = health
        cachedRelayHealthOrigin = origin
        relayProtocolPolicy = health.protocolPolicy
        relayHealthStatus = health
    }

    private func clearRelayHealthCache() {
        cachedRelayHealth = nil
        cachedRelayHealthOrigin = nil
        relayProtocolPolicy = nil
        relayHealthStatus = nil
    }

    private func relayClientAndHealth(
        forceRefreshHealth: Bool = false,
        allowRemoteFallback: Bool = true
    ) async throws -> (RelayClient, RelayHealth) {
        relayOrigin = try TransportSecurityPolicy.validatedRelayOrigin(relayOrigin).absoluteString
        persistRelayOrigin()
        let primaryClient = currentRelayClient

        if !forceRefreshHealth,
           cachedRelayHealthOrigin == relayOrigin,
           let cachedRelayHealth
        {
            return (primaryClient, cachedRelayHealth)
        }

        do {
            let health = try await primaryClient.health()
            cacheRelayHealth(health, for: relayOrigin)
            return (primaryClient, health)
        } catch {
            guard allowRemoteFallback, Self.isBootstrapLocalRelay(relayOrigin) else {
                throw error
            }

            let fallback = Self.defaultRemoteRelayOrigin
            guard fallback != relayOrigin else {
                throw error
            }

            relayOrigin = fallback
            persistRelayOrigin()
            let fallbackClient = currentRelayClient
            let health = try await fallbackClient.health()
            cacheRelayHealth(health, for: relayOrigin)
            statusMessage = "Switched this Mac to the HTTPS relay."
            return (fallbackClient, health)
        }
    }

    private func sessionIsUsable(_ session: RelaySession?) -> Bool {
        guard let session else {
            return false
        }
        guard let expiry = ISO8601DateFormatter().date(from: session.expiresAt) else {
            return false
        }
        return expiry.timeIntervalSinceNow > 30
    }

    private func bootstrapRelaySession(identity: LocalIdentity) async throws -> RegisterResponse {
        let (client, _) = try await relayClientAndHealth(forceRefreshHealth: true)
        let registration = try await client.register(identity: identity)
        relaySession = registration.session
        currentUser = registration.user
        linkedDevices = (registration.devices ?? []).sorted { $0.updatedAt > $1.updatedAt }
        linkedDeviceEvents = (registration.deviceEvents ?? []).sorted { $0.createdAt > $1.createdAt }
        return registration
    }

    private func mergeRegisteredIdentity(_ identity: LocalIdentity, registered: RelayUser) -> LocalIdentity {
        LocalIdentity(
            id: identity.id,
            username: registered.username.isEmpty ? identity.username : registered.username,
            displayName: registered.displayName.isEmpty ? identity.displayName : registered.displayName,
            createdAt: identity.createdAt,
            storageMode: identity.storageMode,
            fingerprint: identity.fingerprint,
            recoveryFingerprint: identity.recoveryFingerprint,
            recoveryPublicJwk: identity.recoveryPublicJwk,
            recoveryRepresentation: identity.recoveryRepresentation,
            signingPublicJwk: identity.signingPublicJwk,
            signingRepresentation: identity.signingRepresentation,
            encryptionPublicJwk: identity.encryptionPublicJwk,
            encryptionRepresentation: identity.encryptionRepresentation,
            prekeyCreatedAt: identity.prekeyCreatedAt,
            prekeyFingerprint: identity.prekeyFingerprint,
            prekeyPublicJwk: identity.prekeyPublicJwk,
            prekeyRepresentation: identity.prekeyRepresentation,
            prekeySignature: identity.prekeySignature,
            standardsMlsKeyPackage: identity.standardsMlsKeyPackage,
            standardsMlsState: identity.standardsMlsState,
            standardsSignalBundle: identity.standardsSignalBundle,
            standardsSignalState: identity.standardsSignalState
        )
    }

    private func ensureRelaySession(for identity: LocalIdentity) async throws {
        guard !sessionIsUsable(relaySession) else {
            return
        }
        _ = try await bootstrapRelaySession(identity: identity)
    }

    private func refreshUnlockedDeviceSessionMetadata() {
        appInstanceId = deviceSecretStore.unlockedAppInstanceIdentifier()
        currentDeviceDescriptor = deviceSecretStore.unlockedDeviceDescriptor()
        refreshLocalDeviceInventory()
    }

    private func clearUnlockedDeviceSessionMetadata() {
        appInstanceId = nil
        currentDeviceDescriptor = nil
        refreshLocalDeviceInventory()
    }

    private func isUserCancellation(_ error: Error) -> Bool {
        if let portabilityError = error as? AccountPortabilityError {
            return portabilityError == .exportCancelled || portabilityError == .importCancelled
        }

        if let deviceError = error as? DeviceSecretStoreError {
            return deviceError == .userCancelled
        }

        let nsError = error as NSError
        return nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError
    }

    private func reloadLocalProfiles(preferredUserId: String? = nil) throws {
        let catalog = try identityStore.loadCatalog()
        localProfiles = catalog.identities

        let targetUserId = preferredUserId ?? catalog.activeIdentityId
        currentIdentity = catalog.identities.first(where: { $0.id == targetUserId }) ?? catalog.identities.first

        if let identity = currentIdentity {
            threadRecords = try threadStateStore.loadRecords(for: identity)
            contactSecurityState = try securityStateStore.loadState(for: identity)
        } else {
            threadRecords = [:]
            contactSecurityState = ContactSecurityState(version: 1, contacts: [:], events: [])
        }
        refreshLocalDeviceInventory()
    }

    private func persistCurrentIdentity(_ identity: LocalIdentity) throws {
        _ = try identityStore.saveIdentity(identity, makeActive: true)
        currentIdentity = identity
        localProfiles = try identityStore.loadIdentities()
        refreshLocalDeviceInventory()
    }

    private func refreshLocalDeviceInventory() {
        let base = deviceSecretStore.inventorySnapshot()
        localDeviceInventory = LocalDeviceInventory(
            vaultStorageMode: base.vaultStorageMode,
            vaultKeyPresent: base.vaultKeyPresent,
            metadataDirectoryLabel: base.metadataDirectoryLabel,
            appInstanceId: base.appInstanceId,
            deviceId: base.deviceId,
            deviceKeyStorageMode: base.deviceKeyStorageMode,
            profileCount: localProfiles.count,
            profiles: localProfiles
                .map {
                    LocalDeviceInventoryProfile(
                        id: $0.id,
                        username: $0.username,
                        displayName: $0.displayName,
                        createdAt: $0.createdAt,
                        directoryCode: currentUser?.id == $0.id ? currentUser?.directoryCode : nil,
                        fingerprint: $0.fingerprint,
                        storageMode: $0.storageMode
                    )
                }
                .sorted { $0.username.localizedCaseInsensitiveCompare($1.username) == .orderedAscending }
        )
    }

    private func clearRemoteWorkspace(preserveRelaySession: Bool = false) {
        stopLiveEvents()
        if !preserveRelaySession {
            relaySession = nil
            currentUser = nil
            linkedDeviceEvents = []
            linkedDevices = []
        }
        users = []
        threads = []
        archivedThreads = []
        selectedThreadID = nil
        draftText = ""
        transparency = .empty
        liveSyncStatus = "Live sync not connected."
        notificationKnownMessageIdsByThread = [:]
        notificationStatePrimed = false
    }

    func bootstrap() async {
        guard !bootstrapStarted else {
            return
        }
        bootstrapStarted = true
        do {
            relayOrigin = try TransportSecurityPolicy.validatedRelayOrigin(relayOrigin).absoluteString
            persistRelayOrigin()
            integrityReport = await DeviceRiskSignals.capture()

            if identityStore.hasStoredProfiles() && !deviceSecretStore.isUnlocked() {
                clearUnlockedDeviceSessionMetadata()
                localVaultLocked = true
                statusMessage = "Unlock the local Notrus vault on this Mac to reopen encrypted accounts and session state."
                return
            }

            refreshUnlockedDeviceSessionMetadata()
            try reloadLocalProfiles()
            if currentIdentity != nil {
                try await registerAndSync()
                await prepareMacNotificationsIfEnabled()
            } else {
                localVaultLocked = false
                statusMessage = "Create or import a device-protected Notrus profile to begin."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func beginBlockingBusy(_ message: String) {
        isBusy = true
        blockingBusyMessage = message
        statusMessage = message
        errorMessage = nil
    }

    private func endBlockingBusy() {
        blockingBusyMessage = nil
        isBusy = false
    }

    func unlockLocalVault() async {
        beginBlockingBusy("Unlocking the local Notrus vault on this Mac...")
        defer { endBlockingBusy() }

        do {
            let method = try await deviceSecretStore.unlockInteractively(
                reason: "Unlock Notrus to reopen local identities, ratchet state, and contact verification records.",
                allowCreation: false
            )
            localVaultLocked = false
            integrityReport = await DeviceRiskSignals.capture()
            refreshUnlockedDeviceSessionMetadata()
            try reloadLocalProfiles()
            if currentIdentity != nil {
                try await registerAndSync()
                await prepareMacNotificationsIfEnabled()
            } else {
                statusMessage = "Unlocked the local vault with \(method). Create or import a profile to continue."
            }
        } catch {
            if let deviceError = error as? DeviceSecretStoreError, deviceError == .userCancelled {
                errorMessage = "macOS cancelled the local sign-in request before the Notrus vault opened. Try unlock again. If this Mac lost the old vault key, reset the local vault and import a recovery archive."
            } else if let deviceError = error as? DeviceSecretStoreError, deviceError == .authenticationFailed {
                errorMessage = "macOS rejected the local sign-in request. If this vault was created under an older biometric-only policy, use Touch ID once or reset the local vault and import a recovery archive."
            } else if let deviceError = error as? DeviceSecretStoreError, deviceError == .missingVaultKey {
                errorMessage = deviceError.localizedDescription
            } else {
                errorMessage = error.localizedDescription
            }
        }
    }

    func lockLocalVault() {
        deviceSecretStore.lock()
        localVaultLocked = identityStore.hasStoredProfiles()
        currentIdentity = nil
        localProfiles = []
        threadRecords = [:]
        contactSecurityState = ContactSecurityState(version: 1, contacts: [:], events: [])
        clearRemoteWorkspace()
        clearUnlockedDeviceSessionMetadata()
        statusMessage = "Locked the local Notrus vault on this Mac."
    }

    func persistRelayOrigin() {
        if let validated = try? TransportSecurityPolicy.validatedRelayOrigin(relayOrigin) {
            let previous = UserDefaults.standard.string(forKey: relayOriginKey)
            relayOrigin = validated.absoluteString
            UserDefaults.standard.set(relayOrigin, forKey: relayOriginKey)
            if previous != relayOrigin {
                relaySession = nil
                clearRelayHealthCache()
                stopLiveEvents()
            }
        }
    }

    func persistWitnessOrigins() {
        UserDefaults.standard.set(witnessOriginsText, forKey: witnessOriginsKey)
    }

    func persistPrivacyMode() {
        UserDefaults.standard.set(privacyModeEnabled, forKey: privacyModeKey)
    }

    func persistReadReceiptsPreference() {
        UserDefaults.standard.set(sendReadReceiptsToOthers, forKey: readReceiptsKey)
        UserDefaults.standard.set(showReadReceiptsFromOthers, forKey: showReadReceiptsKey)
        if !sendReadReceiptsToOthers {
            lastSentReadReceiptByThread.removeAll()
        }
    }

    func persistCallPreferences() {
        if !callsEnabled {
            activeCall = nil
            stopCallCue()
            callTimeoutTask?.cancel()
        }
        UserDefaults.standard.set(callsEnabled, forKey: callsEnabledKey)
        UserDefaults.standard.set(callsContactsOnly, forKey: callsContactsOnlyKey)
        UserDefaults.standard.set(callsVerifiedOnly, forKey: callsVerifiedOnlyKey)
        UserDefaults.standard.set(callsForceTurnInPrivacyMode, forKey: callsForceTurnInPrivacyModeKey)
        UserDefaults.standard.set(callRingtoneEnabled, forKey: callRingtoneEnabledKey)
    }

    func startVoiceCall(thread: ConversationThread) async {
        guard let identity = currentIdentity else {
            errorMessage = "Choose a local Mac profile before starting a call."
            return
        }
        if let existingCall = activeCall,
           !terminalCallPhases.contains(existingCall.phase) {
            errorMessage = "Finish the current call before starting another one."
            return
        }
        guard let remote = callRemoteParticipant(in: thread, currentUserId: identity.id) else {
            errorMessage = "Voice calls are currently limited to one-to-one conversations."
            return
        }
        if let rejection = callPreflightRejection(thread: thread, currentUserId: identity.id, remote: remote) {
            errorMessage = rejection
            return
        }
        guard await ensureMicrophonePermissionForCall(thread: thread, identity: identity, remote: remote, direction: .outgoing) else {
            return
        }
        let now = ISO8601DateFormatter().string(from: Date())
        let callId = UUID().uuidString.lowercased()
        forgetLocallyClosedCall(callId)
        let mediaStatus = callMediaEngine.startLocalAudio(muted: false)
        activeCall = ActiveCallState(
            callId: callId,
            threadId: thread.id,
            remoteUserId: remote.id,
            remoteName: remote.displayName.isEmpty ? remote.username : remote.displayName,
            direction: .outgoing,
            phase: .calling,
            startedAt: now,
            updatedAt: now,
            mediaStatus: mediaStatus,
            routingStatus: "Preparing encrypted call signaling..."
        )
        statusMessage = "Starting encrypted voice call signaling..."
        errorMessage = nil
        scheduleCallTimeout(callId: callId)
        playCallCueIfEnabled(incoming: false)
        do {
            let routingStatus = try await postCallSignal(
                thread: thread,
                identity: identity,
                callId: callId,
                kind: "call-offer",
                action: "voice-offer"
            )
            if activeCall?.callId == callId {
                activeCall = activeCall?.copy(
                    phase: .ringing,
                    updatedAt: ISO8601DateFormatter().string(from: Date()),
                    routingStatus: routingStatus
                )
            }
            statusMessage = "Encrypted call offer sent to \(remote.displayName.isEmpty ? remote.username : remote.displayName)."
        } catch {
            if activeCall?.callId == callId {
                activeCall = activeCall?.copy(
                    phase: .failed,
                    updatedAt: ISO8601DateFormatter().string(from: Date()),
                    routingStatus: "Call signaling failed."
                )
            }
            stopCallCue()
            errorMessage = error.localizedDescription
        }
    }

    func acceptActiveCall() async {
        guard let requestedCall = activeCall, currentIdentity != nil else { return }
        do {
            try await sync(automatic: true)
        } catch {
            errorMessage = "Could not refresh call state before answering. Sync and try again."
            return
        }
        guard let call = activeCall, call.callId == requestedCall.callId, let identity = currentIdentity else { return }
        guard let thread = (threads + archivedThreads).first(where: { $0.id == call.threadId }) else { return }
        if let staleReason = staleIncomingCallReason(call: call, thread: thread, identityId: identity.id) {
            rememberLocallyClosedCall(call.callId)
            callTimeoutTask?.cancel()
            stopCallCue()
            callMediaEngine.stopLocalAudio()
            activeCall = call.copy(
                phase: .ended,
                updatedAt: ISO8601DateFormatter().string(from: Date()),
                routingStatus: staleReason == "expired" ?
                    "This call invite expired before it was answered." :
                    "This call was already closed by the other device."
            )
            errorMessage = "This call session is no longer active."
            return
        }
        guard await ensureMicrophonePermissionForCall(thread: thread, identity: identity) else {
            return
        }
        let mediaStatus = callMediaEngine.startLocalAudio(muted: call.muted)
        let acceptedAt = ISO8601DateFormatter().string(from: Date())
        stopCallCue()
        activeCall = call.copy(
            phase: .signalingReady,
            updatedAt: acceptedAt,
            connectedAt: acceptedAt,
            mediaStatus: mediaStatus,
            routingStatus: "Accepting encrypted call signaling..."
        )
        do {
            let routingStatus = try await postCallSignal(
                thread: thread,
                identity: identity,
                callId: call.callId,
                kind: "call-accepted",
                action: "voice-accepted"
            )
            if activeCall?.callId == call.callId {
                activeCall = activeCall?.copy(
                    phase: .signalingReady,
                    updatedAt: ISO8601DateFormatter().string(from: Date()),
                    connectedAt: activeCall?.connectedAt ?? acceptedAt,
                    routingStatus: routingStatus
                )
            }
            statusMessage = "Encrypted call signaling accepted."
            errorMessage = nil
            do {
                let refreshedThread = (threads + archivedThreads).first(where: { $0.id == call.threadId }) ?? thread
                let answerRoutingStatus = try await postCallSignal(
                    thread: refreshedThread,
                    identity: identity,
                    callId: call.callId,
                    kind: "call-answer",
                    action: "voice-answer"
                )
                if activeCall?.callId == call.callId {
                    activeCall = activeCall?.copy(
                        updatedAt: ISO8601DateFormatter().string(from: Date()),
                        routingStatus: answerRoutingStatus
                    )
                }
            } catch {
                rememberLocallyClosedCall(call.callId)
                callMediaEngine.stopLocalAudio()
                stopCallCue()
                activeCall = activeCall?.copy(
                    phase: .failed,
                    updatedAt: ISO8601DateFormatter().string(from: Date()),
                    routingStatus: "Call media answer failed."
                )
                errorMessage = error.localizedDescription
                postTerminalCallSignalIfPossible(
                    thread: thread,
                    callId: call.callId,
                    kind: "call-error",
                    action: "voice-error"
                )
            }
        } catch {
            rememberLocallyClosedCall(call.callId)
            callTimeoutTask?.cancel()
            callMediaEngine.stopLocalAudio()
            stopCallCue()
            if activeCall?.callId == call.callId {
                activeCall = activeCall?.copy(
                    phase: .ended,
                    updatedAt: ISO8601DateFormatter().string(from: Date()),
                    routingStatus: "This call session is no longer active."
                )
            }
            errorMessage = error.localizedDescription
        }
    }

    func declineActiveCall() async {
        await endOrRejectActiveCall(kind: "call-rejected", action: "voice-rejected", finalPhase: .ended)
    }

    func endActiveCall() async {
        await endOrRejectActiveCall(kind: "call-ended", action: "voice-ended", finalPhase: .ended)
    }

    func dismissActiveCall() {
        if let call = activeCall {
            rememberLocallyClosedCall(call.callId)
        }
        callTimeoutTask?.cancel()
        stopCallCue()
        callMediaEngine.stopLocalAudio()
        activeCall = nil
        errorMessage = nil
    }

    func toggleActiveCallMuted() {
        guard var call = activeCall else { return }
        call.muted.toggle()
        callMediaEngine.setMuted(call.muted)
        activeCall = call
    }

    func toggleActiveCallSpeaker() {
        guard var call = activeCall else { return }
        call.speakerEnabled.toggle()
        activeCall = call
    }

    func refreshMicrophonePermissionStatus() {
        switch AVCaptureDevice.authorizationStatus(for: .audio) {
        case .authorized:
            microphonePermissionStatus = "granted"
        case .notDetermined:
            microphonePermissionStatus = "not requested"
        case .denied, .restricted:
            microphonePermissionStatus = "denied"
        @unknown default:
            microphonePermissionStatus = "unknown"
        }
    }

    func openMicrophonePrivacySettings() {
        guard let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone") else {
            return
        }
        NSWorkspace.shared.open(url)
    }

    func persistHapticFeedbackPreference() {
        UserDefaults.standard.set(hapticFeedbackEnabled, forKey: hapticFeedbackKey)
    }

    func setMacAppActive(_ active: Bool) {
        macAppActive = active
        if active {
            refreshMicrophonePermissionStatus()
        }
    }

    func persistMacNotificationPreferences() {
        UserDefaults.standard.set(macNotificationsEnabled, forKey: macNotificationsEnabledKey)
        UserDefaults.standard.set(macNotificationContentVisibility.rawValue, forKey: macNotificationContentVisibilityKey)
        UserDefaults.standard.set(macNotificationGroupPreviewEnabled, forKey: macNotificationGroupPreviewEnabledKey)
        if macNotificationsEnabled {
            Task { @MainActor [weak self] in
                await self?.prepareMacNotificationsIfEnabled()
            }
        }
    }

    private func prepareMacNotificationsIfEnabled() async {
        guard macNotificationsEnabled else {
            return
        }
        _ = await ensureMacNotificationPermission()
    }

    private func postMacNotificationsIfNeeded(for syncedThreads: [ConversationThread], identityId: String) async {
        let nextKnown = syncedThreads.reduce(into: [String: Set<String>]()) { partial, thread in
            partial[thread.id] = Set(thread.messages.map(\.id))
        }

        guard notificationStatePrimed else {
            notificationKnownMessageIdsByThread = nextKnown
            notificationStatePrimed = true
            return
        }

        guard macNotificationsEnabled else {
            notificationKnownMessageIdsByThread = nextKnown
            return
        }

        guard !macAppActive else {
            notificationKnownMessageIdsByThread = nextKnown
            return
        }

        guard await ensureMacNotificationPermission() else {
            notificationKnownMessageIdsByThread = nextKnown
            return
        }

        for thread in syncedThreads where !isThreadMuted(thread.id) {
            let knownIds = notificationKnownMessageIdsByThread[thread.id] ?? []
            let newRemoteMessages = thread.messages.filter { message in
                message.senderId != identityId && !knownIds.contains(message.id) && message.status == "ok"
            }
            for message in newRemoteMessages {
                await postMacNotification(for: message, in: thread)
            }
        }

        notificationKnownMessageIdsByThread = nextKnown
    }

    private func ensureMacNotificationPermission() async -> Bool {
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
            return true
        case .notDetermined:
            return (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
        case .denied:
            return false
        @unknown default:
            return false
        }
    }

    private func postMacNotification(for message: DecryptedMessage, in thread: ConversationThread) async {
        let content = UNMutableNotificationContent()
        let effectiveVisibility: MacNotificationContentVisibility = privacyModeEnabled ? .hidden : macNotificationContentVisibility
        let isGroup = thread.rawThread.participantIds.count > 2
        switch effectiveVisibility {
        case .hidden:
            content.title = "New secure message"
            content.body = "Open Notrus to read."
        case .senderOnly:
            content.title = message.senderName
            content.body = isGroup ? "New group message" : "New message"
        case .fullPreview:
            content.title = message.senderName
            if isGroup && !macNotificationGroupPreviewEnabled {
                content.body = "New group message"
            } else {
                content.body = String(message.body.prefix(180))
            }
        }
        content.sound = .default
        content.userInfo = ["threadId": thread.id]

        let request = UNNotificationRequest(
            identifier: "notrus-\(thread.id)-\(message.id)",
            content: content,
            trigger: nil
        )
        try? await UNUserNotificationCenter.current().add(request)
    }

    private func postMacCallNotification(call: ActiveCallState, missed: Bool = false) async {
        guard macNotificationsEnabled else { return }
        guard await ensureMacNotificationPermission() else { return }

        let content = UNMutableNotificationContent()
        let effectiveVisibility: MacNotificationContentVisibility = privacyModeEnabled ? .hidden : macNotificationContentVisibility
        let callerText = effectiveVisibility == .hidden ? "Notrus call" : call.remoteName
        if missed {
            content.title = effectiveVisibility == .hidden ? "Missed Notrus call" : "Missed call from \(callerText)"
            content.body = "Open Notrus to view call history."
        } else if call.direction == .incoming {
            content.title = effectiveVisibility == .hidden ? "Incoming Notrus call" : "Incoming call from \(callerText)"
            content.body = "Answer or decline the encrypted voice call."
            content.categoryIdentifier = "notrus-call"
        } else {
            content.title = effectiveVisibility == .hidden ? "Notrus call" : "Calling \(callerText)"
            content.body = call.routingStatus
        }
        content.sound = callRingtoneEnabled ? .default : nil
        content.userInfo = [
            "threadId": call.threadId,
            "callId": call.callId,
        ]

        let request = UNNotificationRequest(
            identifier: "notrus-call-\(call.callId)-\(missed ? "missed" : call.phase.rawValue)",
            content: content,
            trigger: nil
        )
        try? await UNUserNotificationCenter.current().add(request)
    }

    private func applyPrivacyDelayIfEnabled(_ kind: PrivacyDelayKind) async {
        guard privacyModeEnabled else {
            return
        }
        let delayMilliseconds: UInt64
        switch kind {
        case .sync:
            delayMilliseconds = UInt64.random(in: 250...900)
        case .interactive:
            delayMilliseconds = UInt64.random(in: 120...420)
        case .delivery:
            delayMilliseconds = UInt64.random(in: 150...500)
        }
        try? await Task.sleep(nanoseconds: delayMilliseconds * 1_000_000)
    }

    func createIdentity() async {
        let displayName = onboardingDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let username = onboardingUsername.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        guard !displayName.isEmpty else {
            errorMessage = "Enter a display name."
            return
        }

        guard username.range(of: #"^[a-z0-9._-]{3,24}$"#, options: .regularExpression) != nil else {
            errorMessage = "Username must be 3-24 lowercase characters using letters, numbers, dots, dashes, or underscores."
            return
        }
        if let existing = localProfiles.first(where: { $0.username.caseInsensitiveCompare(username) == .orderedSame }) {
            errorMessage = "That username is already stored locally on this Mac as \(existing.displayName) (\(existing.id)). Switch to that profile or delete it first."
            return
        }

        beginBlockingBusy("Creating a device-protected macOS identity...")
        defer { endBlockingBusy() }

        do {
            relayOrigin = try TransportSecurityPolicy.validatedRelayOrigin(relayOrigin).absoluteString
            persistRelayOrigin()
            let unlockMethod = try await deviceSecretStore.unlockInteractively(
                reason: "Approve local device protection before creating this macOS Notrus profile.",
                allowCreation: !identityStore.hasStoredProfiles()
            )
            refreshUnlockedDeviceSessionMetadata()
            let identity = try await NativeExecution.run {
                try NotrusCrypto.createIdentity(displayName: displayName, username: username)
            }
            let standards = try await NativeExecution.run {
                try StandardsCoreBridge.createIdentity(
                    displayName: displayName,
                    threadUserId: identity.id,
                    username: username
                )
            }
            let standardsIdentity = identity.updatingStandards(
                mlsKeyPackage: standards.mlsKeyPackage,
                mlsState: standards.mlsState,
                signalBundle: standards.signalBundle,
                signalState: standards.signalState
            )
            let registration = try await bootstrapRelaySession(identity: standardsIdentity)
            let registeredIdentity = mergeRegisteredIdentity(standardsIdentity, registered: registration.user)
            _ = try identityStore.saveIdentity(registeredIdentity, makeActive: true)
            try threadStateStore.saveRecords([:], for: registeredIdentity)
            refreshUnlockedDeviceSessionMetadata()
            try reloadLocalProfiles(preferredUserId: registeredIdentity.id)
            clearRemoteWorkspace()
            localVaultLocked = false
            onboardingDisplayName = ""
            onboardingUsername = ""
            try await sync()
            statusMessage = "Created a device-protected macOS profile with \(unlockMethod)."
        } catch {
            errorMessage = renderCreateIdentityError(error, attemptedUsername: username)
        }
    }

    private func renderCreateIdentityError(_ error: Error, attemptedUsername: String) -> String {
        let message = error.localizedDescription
        let normalized = message.lowercased()
        let localSummary = localProfiles
            .sorted { $0.username.localizedCaseInsensitiveCompare($1.username) == .orderedAscending }
            .map { "@\($0.username) (\($0.id))" }
            .joined(separator: "; ")
        if normalized.contains("already bound to another relay account") ||
            normalized.contains("reserved by a deactivated relay account")
        {
            return "That username is already taken. Choose another username."
        }
        if
            normalized.contains("already bound to a different device identity") ||
            normalized.contains("device identity does not match the stored account record")
        {
            let sameUsername = localProfiles.contains { $0.username.caseInsensitiveCompare(attemptedUsername) == .orderedSame }
            if !sameUsername {
                return "That username is already registered on the relay by a different account identity. Local profiles on this Mac: \(localSummary.isEmpty ? "none" : localSummary)."
            }
            if sameUsername {
                return "\(message) Local profiles on this Mac: \(localSummary.isEmpty ? "none" : localSummary). The same username already exists in the local vault."
            }
            return "\(message) Local profiles on this Mac: \(localSummary.isEmpty ? "none" : localSummary)."
        }
        return message
    }

    private func ensureStandardsIdentityMaterial(for identity: LocalIdentity) async throws -> LocalIdentity {
        guard !identity.hasCompleteStandardsState else {
            return identity
        }

        let repaired = try await NativeExecution.run {
            try StandardsCoreBridge.createIdentity(
                displayName: identity.displayName,
                threadUserId: identity.id,
                username: identity.username
            )
        }

        let updated = identity.updatingStandards(
            mlsKeyPackage: repaired.mlsKeyPackage,
            mlsState: repaired.mlsState,
            signalBundle: repaired.signalBundle,
            signalState: repaired.signalState
        )
        try persistCurrentIdentity(updated)
        statusMessage = "Rebuilt missing local standards state for \(updated.displayName) on this Mac."
        return updated
    }

    func registerAndSync() async throws {
        guard var identity = currentIdentity else {
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        identity = try await ensureStandardsIdentityMaterial(for: identity)

        if let mlsState = identity.standardsMlsState {
            let refreshed = try await NativeExecution.run {
                try StandardsCoreBridge.refreshMlsKeyPackage(mlsState: mlsState)
            }
            identity = identity.updatingStandards(
                mlsKeyPackage: refreshed.mlsKeyPackage,
                mlsState: refreshed.mlsState
            )
            try persistCurrentIdentity(identity)
        }

        if let signalState = identity.standardsSignalState {
            let refreshed = try await NativeExecution.run {
                try StandardsCoreBridge.refreshSignalBundle(signalState: signalState)
            }
            identity = identity.updatingStandards(
                signalBundle: refreshed.signalBundle,
                signalState: refreshed.signalState
            )
            try persistCurrentIdentity(identity)
        }

        let registration = try await bootstrapRelaySession(identity: identity)
        currentUser = registration.user
        try await sync()
    }

    func syncNow() async {
        do {
            try await sync()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func resetTransparencyTrust() async {
        let relayKey = relayOrigin.trimmingCharacters(in: .whitespacesAndNewlines)
        transparencyPins.removeValue(forKey: relayKey)
        transparencySignerPins.removeValue(forKey: relayKey)
        Self.persistPinnedHeads(transparencyPins)
        Self.persistPinnedSignerKeys(transparencySignerPins)
        transparency = .empty
        statusMessage = "Cleared pinned transparency trust for this relay on this Mac. Syncing the current relay state again..."
        errorMessage = nil

        do {
            try await sync()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func sync(automatic: Bool = false) async throws {
        guard var identity = currentIdentity else {
            return
        }

        try await ensureRelaySession(for: identity)
        let (client, health) = try await relayClientAndHealth()
        relayProtocolPolicy = health.protocolPolicy
        await applyPrivacyDelayIfEnabled(.sync)
        let payload = try await client.sync()
        let refreshSecurityInline = !automatic || transparency == .empty
        let transparencySnapshot = refreshSecurityInline ? try await client.transparency() : nil
        let deviceSnapshot = refreshSecurityInline ? try await client.securityDevices() : nil
        let directory = payload.users.sorted { $0.username < $1.username }
        let lookup = directory.reduce(into: [String: RelayUser]()) { partial, user in
            partial[user.id] = user
        }
        if let transparencySnapshot {
            transparency = try await verifyTransparency(
                entryCount: transparencySnapshot.entryCount ?? transparencySnapshot.transparencyEntries?.count ?? 0,
                entries: transparencySnapshot.transparencyEntries ?? [],
                expectedHead: transparencySnapshot.transparencyHead,
                expectedSignature: transparencySnapshot.transparencySignature,
                signer: transparencySnapshot.transparencySigner
            )
        }
        contactSecurityState = reconcileContactSecurityState(users: directory, identity: identity)

        let decryptedThreads = try payload.threads
            .compactMap { thread -> ConversationThread? in
                return try materialize(thread: thread, usersById: lookup, identity: &identity)
            }
            .sorted(by: sortConversationThreads)
        let listableThreads = decryptedThreads.filter { shouldListThread($0) }
        let visibleThreads = listableThreads.filter { !isArchived(threadRecords[$0.id]) }
        let archived = listableThreads.filter { isArchived(threadRecords[$0.id]) }

        await postMacNotificationsIfNeeded(for: decryptedThreads, identityId: identity.id)

        if identity != currentIdentity {
            try persistCurrentIdentity(identity)
        }
        try persistThreadStore()
        try persistSecurityState()

        publishIfChanged(\.users, directory)
        publishIfChanged(\.currentUser, lookup[identity.id])
        if let deviceSnapshot {
            publishIfChanged(\.linkedDevices, deviceSnapshot.devices.sorted { $0.updatedAt > $1.updatedAt })
            publishIfChanged(\.linkedDeviceEvents, deviceSnapshot.deviceEvents.sorted { $0.createdAt > $1.createdAt })
        }
        publishIfChanged(\.threads, visibleThreads)
        publishIfChanged(\.archivedThreads, archived)
        reconcileCallSignals(threads: visibleThreads + archived, identityId: identity.id)
        lastSuccessfulSyncAt = NotrusCrypto.isoNow()
        if !refreshSecurityInline {
            scheduleBackgroundSecurityRefresh()
        }

        if selectedThreadID == nil {
            selectedThreadID = visibleThreads.first?.id
        } else if !visibleThreads.contains(where: { $0.id == selectedThreadID }) {
            selectedThreadID = visibleThreads.first?.id
        }

        if !automatic {
            if !transparency.chainValid {
                statusMessage = "Synced \(directory.count) identities and \(visibleThreads.count) threads. Transparency verification needs attention."
            } else if hasPendingSecurityActions {
                statusMessage = "Synced \(directory.count) identities and \(visibleThreads.count) threads. Contact security review needs attention."
            } else {
                statusMessage = "Synced \(directory.count) identities and \(visibleThreads.count) threads from the relay."
            }
        }

        await sendReadReceiptForSelectedThread()
        startLiveEventsIfPossible()
    }

    private func startLiveEventsIfPossible() {
        guard
            currentIdentity != nil,
            !localVaultLocked,
            let sessionToken = relaySession?.token,
            !sessionToken.isEmpty
        else {
            stopLiveEvents()
            return
        }

        if liveEventsTask != nil,
           liveEventsOrigin == relayOrigin,
           liveEventsSessionToken == sessionToken {
            startLivePollingIfPossible(origin: relayOrigin, sessionToken: sessionToken)
            return
        }

        stopLiveEvents()
        let origin = relayOrigin
        let client = currentRelayClient
        liveEventsOrigin = origin
        liveEventsSessionToken = sessionToken
        liveSyncStatus = "Live sync connecting..."
        if liveCallDeliveryActivity == nil {
            liveCallDeliveryActivity = ProcessInfo.processInfo.beginActivity(
                options: [.userInitiated],
                reason: "Notrus live call delivery"
            )
        }
        startLivePollingIfPossible(origin: origin, sessionToken: sessionToken)

        liveEventsTask = Task.detached { [weak self] in
            var reconnectDelayNs: UInt64 = 1_200_000_000
            while !Task.isCancelled {
                do {
                    let stream = try client.liveEvents()
                    await self?.noteLiveEventsConnected()
                    for try await _ in stream {
                        if Task.isCancelled {
                            break
                        }
                        await self?.scheduleLiveSyncFromEvent()
                    }
                    await self?.noteLiveEventsStreamClosed()
                    reconnectDelayNs = 1_200_000_000
                } catch {
                    if Task.isCancelled {
                        break
                    }
                    await self?.noteLiveEventsDisconnected(error)
                }

                try? await Task.sleep(nanoseconds: reconnectDelayNs)
                reconnectDelayNs = min(reconnectDelayNs * 2, 15_000_000_000)
            }
        }
    }

    private func stopLiveEvents() {
        liveEventsTask?.cancel()
        liveEventsTask = nil
        liveEventsSessionToken = nil
        liveEventsOrigin = nil
        liveEventsConnected = false
        liveSyncDebounceTask?.cancel()
        liveSyncDebounceTask = nil
        livePollingTask?.cancel()
        livePollingTask = nil
        livePollingSessionToken = nil
        livePollingOrigin = nil
        liveSyncInFlight = false
        liveSyncNeedsFollowUp = false
        if let liveCallDeliveryActivity {
            ProcessInfo.processInfo.endActivity(liveCallDeliveryActivity)
            self.liveCallDeliveryActivity = nil
        }
    }

    private func startLivePollingIfPossible(origin: String, sessionToken: String) {
        if livePollingTask != nil,
           livePollingOrigin == origin,
           livePollingSessionToken == sessionToken {
            return
        }

        livePollingTask?.cancel()
        livePollingOrigin = origin
        livePollingSessionToken = sessionToken
        livePollingTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            while !Task.isCancelled {
                guard let self, self.currentIdentity != nil, !self.localVaultLocked else {
                    break
                }
                let shouldPoll = self.activeCall != nil || (!self.liveEventsConnected && self.callsEnabled)
                if shouldPoll {
                    await self.performLiveSync()
                }
                let interval: UInt64
                if self.activeCall != nil {
                    interval = self.privacyModeEnabled ? 1_500_000_000 : 900_000_000
                } else if !self.liveEventsConnected && self.callsEnabled {
                    interval = self.privacyModeEnabled ? 4_000_000_000 : 2_500_000_000
                } else {
                    interval = 8_000_000_000
                }
                try? await Task.sleep(nanoseconds: interval)
            }
        }
    }

    private func noteLiveEventsConnected() {
        liveEventsConnected = true
        liveSyncStatus = "Live sync connected."
        scheduleLiveSyncFromEvent()
    }

    private func noteLiveEventsStreamClosed() {
        liveEventsConnected = false
        liveSyncStatus = "Live sync reconnecting..."
        scheduleLiveSyncFromEvent()
    }

    private func noteLiveEventsDisconnected(_ error: Error) {
        liveEventsConnected = false
        liveSyncStatus = "Live sync reconnecting..."
        scheduleLiveSyncFromEvent()
        if errorMessage == nil {
            errorMessage = nil
        }
    }

    private func scheduleLiveSyncFromEvent() {
        if liveSyncInFlight {
            liveSyncNeedsFollowUp = true
            return
        }
        liveSyncDebounceTask?.cancel()
        liveSyncDebounceTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let delay: UInt64
            if self.callsEnabled || self.activeCall != nil {
                delay = 25_000_000
            } else if self.privacyModeEnabled {
                delay = Self.privacyModeLiveSyncDebounceNs
            } else {
                delay = Self.normalModeLiveSyncDebounceNs
            }
            try? await Task.sleep(nanoseconds: delay)
            await self.performLiveSync()
        }
    }

    private func performLiveSync() async {
        guard !liveSyncInFlight, currentIdentity != nil, !localVaultLocked else {
            return
        }
        liveSyncInFlight = true
        defer { liveSyncInFlight = false }
        do {
            try await sync(automatic: true)
            liveSyncStatus = "Live sync updated."
        } catch {
            liveSyncStatus = "Live sync failed; reconnecting..."
        }
        if liveSyncNeedsFollowUp {
            liveSyncNeedsFollowUp = false
            scheduleLiveSyncFromEvent()
        }
    }

    private func scheduleBackgroundSecurityRefresh() {
        if backgroundSecurityRefreshTask != nil {
            return
        }
        if let lastBackgroundSecurityRefreshAt,
           Date().timeIntervalSince(lastBackgroundSecurityRefreshAt) < Self.backgroundSecurityRefreshInterval {
            return
        }
        backgroundSecurityRefreshTask = Task { @MainActor [weak self] in
            guard let self, self.currentIdentity != nil, !self.localVaultLocked else {
                return
            }
            defer { self.backgroundSecurityRefreshTask = nil }
            do {
                let client = self.currentRelayClient
                let transparencySnapshot = try await client.transparency()
                let deviceSnapshot = try await client.securityDevices()
                let transparency = try await self.verifyTransparency(
                    entryCount: transparencySnapshot.entryCount ?? transparencySnapshot.transparencyEntries?.count ?? 0,
                    entries: transparencySnapshot.transparencyEntries ?? [],
                    expectedHead: transparencySnapshot.transparencyHead,
                    expectedSignature: transparencySnapshot.transparencySignature,
                    signer: transparencySnapshot.transparencySigner
                )
                self.transparency = transparency
                self.publishIfChanged(\.linkedDevices, deviceSnapshot.devices.sorted { $0.updatedAt > $1.updatedAt })
                self.publishIfChanged(\.linkedDeviceEvents, deviceSnapshot.deviceEvents.sorted { $0.createdAt > $1.createdAt })
                self.lastBackgroundSecurityRefreshAt = Date()
            } catch {
                // Silent live-sync security refresh keeps message delivery fast; manual sync still reports errors.
            }
        }
    }

    func presentComposer() {
        composeTitle = ""
        composeSelection = []
        directorySearchQuery = ""
        directorySearchResults = []
        composePresented = true
    }

    func chooseAttachments() async {
        do {
            let imported = try AttachmentGateway.importAttachments()
            appendPendingAttachments(imported)
        } catch {
            if case AttachmentGatewayError.importCancelled = error {
                return
            }
            if let attachmentError = error as? AttachmentGatewayError, case .importCancelled = attachmentError {
                return
            } else {
                errorMessage = error.localizedDescription
            }
        }
    }

    func importDroppedAttachments(from providers: [NSItemProvider]) {
        let targetType = UTType.fileURL.identifier
        let candidates = providers.filter { $0.hasItemConformingToTypeIdentifier(targetType) }
        guard !candidates.isEmpty else {
            return
        }

        let dispatchGroup = DispatchGroup()
        let lock = NSLock()
        var urls: [URL] = []

        for provider in candidates {
            dispatchGroup.enter()
            provider.loadItem(forTypeIdentifier: targetType, options: nil) { item, _ in
                defer { dispatchGroup.leave() }

                let resolvedURL: URL?
                if let url = item as? URL {
                    resolvedURL = url
                } else if let data = item as? Data {
                    resolvedURL = NSURL(absoluteURLWithDataRepresentation: data, relativeTo: nil) as URL?
                } else if let text = item as? String {
                    resolvedURL = URL(string: text)
                } else {
                    resolvedURL = nil
                }

                guard let resolvedURL else {
                    return
                }

                lock.lock()
                urls.append(resolvedURL)
                lock.unlock()
            }
        }

        dispatchGroup.notify(queue: .main) {
            guard !urls.isEmpty else {
                return
            }
            self.addPendingAttachments(from: urls)
        }
    }

    private func addPendingAttachments(from urls: [URL]) {
        do {
            let imported = try AttachmentGateway.importAttachments(from: urls)
            appendPendingAttachments(imported)
        } catch {
            if case AttachmentGatewayError.importCancelled = error {
                return
            }
            errorMessage = error.localizedDescription
        }
    }

    func removePendingAttachment(_ attachmentId: String) {
        pendingAttachments.removeAll { $0.id == attachmentId }
    }

    private func appendPendingAttachments(_ imported: [LocalAttachmentDraft]) {
        let existingIds = Set(pendingAttachments.map(\.id))
        pendingAttachments.append(contentsOf: imported.filter { !existingIds.contains($0.id) })
        statusMessage = "Prepared \(pendingAttachments.count) attachment\(pendingAttachments.count == 1 ? "" : "s") for encrypted send."
    }

    func searchDirectory() async {
        guard let identity = currentIdentity else {
            return
        }

        let query = directorySearchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let localMatches = contacts
            .filter { matchesDirectoryQuery($0, query: query) }

        guard query.count >= 3 else {
            directorySearchResults = localMatches
            if localMatches.isEmpty {
                errorMessage = "Search by username or invite code needs at least 3 characters."
            } else {
                errorMessage = nil
                statusMessage = "Showing local matches for that short search query on this Mac."
            }
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await ensureRelaySession(for: identity)
            await applyPrivacyDelayIfEnabled(.interactive)
            let response = try await currentRelayClient.searchDirectory(query: query.lowercased())
            directorySearchResults = mergeDirectoryMatches(localMatches, response.results.filter { $0.id != identity.id })
            let lookupMode = "username or invite code"
            let count = directorySearchResults.count
            statusMessage = "Directory search over \(lookupMode) returned \(count) result\(count == 1 ? "" : "s")."
        } catch {
            if localMatches.isEmpty {
                errorMessage = error.localizedDescription
            } else {
                directorySearchResults = localMatches
                errorMessage = nil
                statusMessage = "Relay lookup failed, so this Mac is showing local matches only."
            }
        }
    }

    func switchIdentity(to userId: String) async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            _ = try identityStore.setActiveIdentity(userId)
            try reloadLocalProfiles(preferredUserId: userId)
            clearRemoteWorkspace()
            try await registerAndSync()
            if let identity = currentIdentity {
                statusMessage = "Switched to \(identity.displayName)'s local Notrus profile."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func revokeLinkedDevice(_ deviceId: String) async {
        guard let identity = currentIdentity else {
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await ensureRelaySession(for: identity)
            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Approve the linked-device revocation from this Mac."
            )
            refreshUnlockedDeviceSessionMetadata()
            let currentDevice = try await NativeExecution.run {
                try self.deviceSecretStore.deviceDescriptor(
                    reason: "Reuse the approved local Notrus vault session on this Mac."
                )
            }
            let createdAt = ISO8601DateFormatter().string(from: Date())
            let payload = NotrusCrypto.deviceActionSignaturePayload(
                action: "device-revoke",
                createdAt: createdAt,
                signerDeviceId: currentDevice.id,
                targetDeviceId: deviceId,
                userId: identity.id
            )
            let signature = try await NativeExecution.run {
                try self.deviceSecretStore.signDeviceAction(
                    payload,
                    reason: "Reuse the approved local Notrus vault session on this Mac."
                )
            }
            currentDeviceDescriptor = currentDevice
            let response = try await currentRelayClient.revokeDevice(
                userId: identity.id,
                signerDeviceId: currentDevice.id,
                targetDeviceId: deviceId,
                createdAt: createdAt,
                signature: signature
            )
            linkedDevices = response.devices.sorted { $0.updatedAt > $1.updatedAt }
            linkedDeviceEvents = response.deviceEvents.sorted { $0.createdAt > $1.createdAt }
            statusMessage = "Revoked linked device \(deviceId)."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func prepareCurrentAccountExport(secret: String) async -> PreparedRecoveryArchiveExport? {
        guard let identity = currentIdentity else {
            return nil
        }

        guard secret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8 else {
            errorMessage = "Use an export secret with at least 8 characters."
            return nil
        }

        do {
            beginBlockingBusy("Preparing the encrypted recovery archive...")
            defer { endBlockingBusy() }

            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Confirm local device authentication before exporting an encrypted recovery archive."
            )
            refreshUnlockedDeviceSessionMetadata()
            let data = try await NativeExecution.run {
                try AccountPortability.exportArchiveData(
                    identity: identity,
                    secret: secret
                )
            }
            statusMessage = "Choose where to save \(identity.displayName)'s encrypted recovery archive."
            return PreparedRecoveryArchiveExport(
                defaultFileName: "notrus-\(identity.username)-recovery.json",
                displayName: identity.displayName,
                document: RecoveryArchiveDocument(data: data)
            )
        } catch {
            if !isUserCancellation(error) {
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    func completePreparedExport(_ prepared: PreparedRecoveryArchiveExport, result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            AccountPortability.revealExportedArchive(at: url)
            statusMessage = "Exported \(prepared.displayName)'s encrypted recovery archive to \(url.lastPathComponent)."
        case .failure(let error):
            if !isUserCancellation(error) {
                errorMessage = error.localizedDescription
            }
        }
    }

    func importAccount(from url: URL, secret: String) async {
        guard secret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8 else {
            errorMessage = "Use the recovery archive secret to import a profile."
            return
        }

        do {
            beginBlockingBusy("Importing the encrypted recovery archive onto this Mac...")
            defer { endBlockingBusy() }
            let hasScopedAccess = url.startAccessingSecurityScopedResource()
            defer {
                if hasScopedAccess {
                    url.stopAccessingSecurityScopedResource()
                }
            }

            let payload = try await NativeExecution.run {
                try AccountPortability.importArchive(from: url, secret: secret)
            }
            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Confirm local device authentication before importing a recovery archive onto this Mac.",
                allowCreation: !identityStore.hasStoredProfiles()
            )
            refreshUnlockedDeviceSessionMetadata()
            switch payload {
            case .portable(let archive):
                try await importPortableArchive(archive, sourceFileName: url.lastPathComponent)
            case .transfer(let archive):
                try await importTransferArchive(archive, sourceFileName: url.lastPathComponent)
            }
        } catch {
            if !isUserCancellation(error) {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func importPortableArchive(_ archive: PortableAccountArchive, sourceFileName: String) async throws {
        _ = try identityStore.saveIdentity(archive.identity, makeActive: true)
        try reloadLocalProfiles(preferredUserId: archive.identity.id)
        clearRemoteWorkspace()
        try await registerAndSync()
        statusMessage = "Imported \(archive.identity.displayName)'s legacy recovery archive from \(sourceFileName). Chat history was not restored; use Restore chat backup for old messages."
    }

    func prepareCurrentChatBackupExport(secret: String) async -> PreparedChatBackupExport? {
        guard let identity = currentIdentity else {
            return nil
        }

        guard secret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8 else {
            errorMessage = "Use a chat-backup secret with at least 8 characters."
            return nil
        }

        do {
            beginBlockingBusy("Preparing the encrypted chat backup...")
            defer { endBlockingBusy() }

            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Confirm local device authentication before exporting chat history."
            )
            refreshUnlockedDeviceSessionMetadata()
            let records = threadRecords
            let data = try await NativeExecution.run {
                try ChatBackupPortability.exportBackupData(
                    identity: identity,
                    threadRecords: records,
                    secret: secret
                )
            }
            statusMessage = "Choose where to save \(identity.displayName)'s encrypted chat backup."
            return PreparedChatBackupExport(
                defaultFileName: "notrus-\(identity.username)-chat-backup.json",
                displayName: identity.displayName,
                document: RecoveryArchiveDocument(data: data)
            )
        } catch {
            if !isUserCancellation(error) {
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    func completePreparedChatBackupExport(_ prepared: PreparedChatBackupExport, result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            AccountPortability.revealExportedArchive(at: url)
            statusMessage = "Exported \(prepared.displayName)'s encrypted chat backup to \(url.lastPathComponent)."
        case .failure(let error):
            if !isUserCancellation(error) {
                errorMessage = error.localizedDescription
            }
        }
    }

    func importChatBackup(from url: URL, secret: String) async {
        guard secret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8 else {
            errorMessage = "Use the chat-backup secret to restore message history."
            return
        }
        guard let identity = currentIdentity else {
            errorMessage = "Recover or create the account before restoring chat history."
            return
        }

        do {
            beginBlockingBusy("Restoring encrypted chat backup onto this Mac...")
            defer { endBlockingBusy() }
            let hasScopedAccess = url.startAccessingSecurityScopedResource()
            defer {
                if hasScopedAccess {
                    url.stopAccessingSecurityScopedResource()
                }
            }

            let backup = try await NativeExecution.run {
                try ChatBackupPortability.importBackup(from: url, secret: secret)
            }
            guard backup.identity.id == identity.id else {
                errorMessage = "This chat backup belongs to @\(backup.identity.username), not the active account."
                return
            }
            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Confirm local device authentication before restoring chat history onto this Mac."
            )
            refreshUnlockedDeviceSessionMetadata()
            let restoredIdentity = ChatBackupPortability.restoredIdentity(
                current: identity,
                backup: backup.identity
            )
            if restoredIdentity != identity {
                _ = try identityStore.saveIdentity(restoredIdentity, makeActive: true)
                currentIdentity = restoredIdentity
                try reloadLocalProfiles(preferredUserId: restoredIdentity.id)
            }
            threadRecords.merge(backup.threadRecords) { existing, restored in
                mergeThreadStoreRecordsForRestore(existing: existing, restored: restored)
            }
            try persistThreadStore()
            try await sync()
            statusMessage = "Restored \(backup.threadRecords.count) conversations from \(url.lastPathComponent). Attachments are restored as encrypted references; blobs remain relay-backed unless separately available."
        } catch {
            if !isUserCancellation(error) {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func mergeThreadStoreRecordsForRestore(
        existing: ThreadStoreRecord,
        restored: ThreadStoreRecord
    ) -> ThreadStoreRecord {
        var merged = restored
        var messageCache = existing.messageCache
        restored.messageCache.forEach { messageId, restoredState in
            if restoredCacheQuality(restoredState) < restoredCacheQuality(messageCache[messageId]) {
                return
            }
            messageCache[messageId] = restoredState
        }
        merged.messageCache = messageCache
        merged.localTitle = restored.localTitle ?? existing.localTitle
        merged.hiddenAt = restored.hiddenAt ?? existing.hiddenAt
        merged.mutedAt = restored.mutedAt ?? existing.mutedAt
        merged.purgedAt = restored.purgedAt ?? existing.purgedAt
        return merged
    }

    private func restoredCacheQuality(_ cached: CachedMessageState?) -> Int {
        guard let cached else { return -1 }
        if cached.hidden { return 3 }
        if cached.status == "ok", !cached.body.isEmpty || !cached.attachments.isEmpty { return 3 }
        if cached.status == "missing-local-state", !cached.body.isEmpty { return 2 }
        if cached.status != "ciphertext-stored", !cached.body.isEmpty { return 1 }
        return 0
    }

    private func importTransferArchive(_ archive: RecoveryTransferArchive, sourceFileName: String) async throws {
        let normalizedRecovery = try await NativeExecution.run {
            try NotrusCrypto.recoveryAuthority(from: archive.identity.recoveryRepresentation)
        }
        let normalizedIdentity = PortableArchiveIdentitySnapshot(
            id: archive.identity.id,
            username: archive.identity.username,
            displayName: archive.identity.displayName,
            createdAt: archive.identity.createdAt,
            recoveryFingerprint: normalizedRecovery.fingerprint,
            recoveryPublicJwk: normalizedRecovery.publicJwk,
            recoveryRepresentation: archive.identity.recoveryRepresentation
        )
        let rebuiltBase = try await NativeExecution.run {
            try NotrusCrypto.transferredIdentity(from: normalizedIdentity)
        }
        let standards = try await NativeExecution.run {
            try StandardsCoreBridge.createIdentity(
                displayName: normalizedIdentity.displayName,
                threadUserId: normalizedIdentity.id,
                username: normalizedIdentity.username
            )
        }
        let rebuiltIdentity = rebuiltBase.updatingStandards(
            mlsKeyPackage: standards.mlsKeyPackage,
            mlsState: standards.mlsState,
            signalBundle: standards.signalBundle,
            signalState: standards.signalState
        )
        let currentDevice = try await NativeExecution.run {
            try self.deviceSecretStore.deviceDescriptor(
                reason: "Approve importing this recovery archive onto this Mac and publishing a recovery-authorized account reset."
            )
        }
        currentDeviceDescriptor = currentDevice
        let unsignedRequest = NotrusCrypto.normalizedForRelay(AccountResetRequest(
            createdAt: NotrusCrypto.isoNow(),
            device: currentDevice,
            displayName: rebuiltIdentity.displayName,
            encryptionPublicJwk: rebuiltIdentity.encryptionPublicJwk,
            fingerprint: rebuiltIdentity.fingerprint,
            mlsKeyPackage: rebuiltIdentity.standardsMlsKeyPackage,
            prekeyCreatedAt: rebuiltIdentity.prekeyCreatedAt,
            prekeyFingerprint: rebuiltIdentity.prekeyFingerprint,
            prekeyPublicJwk: rebuiltIdentity.prekeyPublicJwk,
            prekeySignature: rebuiltIdentity.prekeySignature,
            recoveryFingerprint: rebuiltIdentity.recoveryFingerprint,
            recoveryPublicJwk: rebuiltIdentity.recoveryPublicJwk,
            recoverySignature: "",
            signalBundle: rebuiltIdentity.standardsSignalBundle,
            signingPublicJwk: rebuiltIdentity.signingPublicJwk,
            userId: rebuiltIdentity.id,
            username: rebuiltIdentity.username
        ))
        let signedRequest = NotrusCrypto.normalizedForRelay(AccountResetRequest(
            createdAt: unsignedRequest.createdAt,
            device: unsignedRequest.device,
            displayName: unsignedRequest.displayName,
            encryptionPublicJwk: unsignedRequest.encryptionPublicJwk,
            fingerprint: unsignedRequest.fingerprint,
            mlsKeyPackage: unsignedRequest.mlsKeyPackage,
            prekeyCreatedAt: unsignedRequest.prekeyCreatedAt,
            prekeyFingerprint: unsignedRequest.prekeyFingerprint,
            prekeyPublicJwk: unsignedRequest.prekeyPublicJwk,
            prekeySignature: unsignedRequest.prekeySignature,
            recoveryFingerprint: unsignedRequest.recoveryFingerprint,
            recoveryPublicJwk: unsignedRequest.recoveryPublicJwk,
            recoverySignature: try await NativeExecution.run {
                try NotrusCrypto.signAccountReset(unsignedRequest, recoveryRepresentation: archive.identity.recoveryRepresentation)
            },
            signalBundle: unsignedRequest.signalBundle,
            signingPublicJwk: unsignedRequest.signingPublicJwk,
            userId: unsignedRequest.userId,
            username: unsignedRequest.username
        ))
        let response = try await currentRelayClient.resetAccount(signedRequest)
        let mergedIdentity = mergeRegisteredIdentity(rebuiltIdentity, registered: response.user)
        relaySession = response.session
        currentUser = response.user
        linkedDevices = (response.devices ?? []).sorted { $0.updatedAt > $1.updatedAt }
        linkedDeviceEvents = (response.deviceEvents ?? []).sorted { $0.createdAt > $1.createdAt }
        try securityStateStore.deleteState(for: mergedIdentity.id)
        try threadStateStore.saveRecords([:], for: mergedIdentity)
        _ = try identityStore.saveIdentity(mergedIdentity, makeActive: true)
        try reloadLocalProfiles(preferredUserId: mergedIdentity.id)
        clearRemoteWorkspace(preserveRelaySession: true)
        try await sync()
        statusMessage = "Imported \(mergedIdentity.displayName)'s \(archive.sourcePlatform) recovery archive from \(sourceFileName) and published a recovery-authorized account reset."
    }

    func resetLocalVault() async {
        beginBlockingBusy("Resetting the local Notrus vault on this Mac...")
        defer { endBlockingBusy() }

        do {
            try threadStateStore.resetAll()
            try securityStateStore.resetAll()
            try identityStore.resetAll()
            try deviceSecretStore.purgeAllLocalSecrets()
            localProfiles = []
            currentIdentity = nil
            threadRecords = [:]
            contactSecurityState = ContactSecurityState(version: 1, contacts: [:], events: [])
            localVaultLocked = false
            clearRemoteWorkspace()
            clearUnlockedDeviceSessionMetadata()
            statusMessage = "Reset the local Notrus vault on this Mac. You can now create a new profile or import a recovery archive."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func createThread() async {
        guard var identity = currentIdentity else {
            return
        }

        guard transparency.chainValid else {
            errorMessage = "Transparency verification needs attention before this Mac creates a new secure thread."
            return
        }

        let selected = Array(composeSelection).sorted()
        guard !selected.isEmpty else {
            errorMessage = "Choose at least one contact."
            return
        }
        guard selected.count + 1 <= Self.maxGroupMembers else {
            errorMessage = "Groups currently support up to \(Self.maxGroupMembers) members. Larger groups are not supported yet."
            return
        }

        if let blockedContact = selected.first(where: { isContactBlocked($0) }) {
            let name = users.first(where: { $0.id == blockedContact })?.displayName ?? "That contact"
            errorMessage = "\(name) is blocked on this Mac. Unblock the contact in Account Center before starting another conversation."
            return
        }

        if let blockedContact = selected.first(where: { contactSecurityState.contacts[$0]?.status == .changed }) {
            let name = users.first(where: { $0.id == blockedContact })?.displayName ?? "That contact"
            errorMessage = "\(name) presented a changed identity key on the relay. Verify the new safety number before starting another conversation."
            return
        }

        if selected.count == 1, let remoteUserId = selected.first {
            if let reusableDirectThreadEntry = threadRecords.first(where: { _, record in
                record.protocolField == "signal-pqxdh-double-ratchet-v1" &&
                    record.standardsSignalPeerUserId == remoteUserId &&
                    (isArchived(record) || isLocallyDeleted(record))
            }) {
                let reusableDirectThreadId = reusableDirectThreadEntry.key
                var reusableRecord = reusableDirectThreadEntry.value
                reusableRecord.hiddenAt = nil
                threadRecords[reusableDirectThreadId] = reusableRecord
                selectedThreadID = reusableDirectThreadId
                composePresented = false
                do {
                    try persistThreadStore()
                    try await sync()
                    selectedThreadID = reusableDirectThreadId
                    statusMessage = reusableRecord.purgedAt == nil
                        ? "Restored the archived direct chat instead of creating a duplicate."
                        : "Reopened the direct chat with local history still hidden and the secure session preserved."
                } catch {
                    errorMessage = error.localizedDescription
                }
                return
            }
        }

        beginBlockingBusy("Creating the secure thread on this Mac...")
        defer { endBlockingBusy() }

        do {
            try restoreDeletedContactsIfPresent(selected)
            try await ensureRelaySession(for: identity)
            let participants = ([identity.id] + selected).sorted()
            let protocolName = NotrusProtocolCatalog.chooseProtocol(participantCount: participants.count)
            let protocolSpec = NotrusProtocolCatalog.spec(for: protocolName)
            let localThreadTitle = composeTitle.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !isProtocolBlocked(protocolName) else {
                throw RelayClientError.requestFailed(
                    "\(protocolSpec.label) is blocked by the active standards policy. Notrus still needs a real PQXDH/Double Ratchet 1:1 path and RFC 9420 MLS groups before this mode can create conversations."
                )
            }
            var participantsById = try await refreshedRoutingUsers(
                selectedUserIds: selected,
                participantsById: composeCandidates.reduce(into: [String: RelayUser]()) { partial, user in
                    partial[user.id] = user
                }
            )
            let participantHandles = selected.compactMap { participantsById[$0]?.contactHandle }
            if protocolName == "signal-pqxdh-double-ratchet-v1", let remoteUserId = selected.first {
                identity = try await resetSignalPeerForFreshDirectChat(identity: identity, remoteUserId: remoteUserId)
                if let refreshedSelf = currentUser, refreshedSelf.id == identity.id {
                    participantsById[identity.id] = refreshedSelf
                }
            }
            let prepared = try await NativeExecution.run {
                let threadId = UUID().uuidString.lowercased()
                let createdAt = NotrusCrypto.isoNow()
                switch protocolName {
                case "signal-pqxdh-double-ratchet-v1":
                    guard participants.count == 2 else {
                        throw RelayClientError.requestFailed("Signal direct threads require exactly two participants.")
                    }
                    guard let remoteUser = participants.compactMap({ participantsById[$0] }).first(where: { $0.id != identity.id }) else {
                        throw RelayClientError.requestFailed("Signal direct threads require one remote participant.")
                    }
                    guard identity.standardsSignalState != nil, identity.standardsSignalBundle != nil else {
                        throw RelayClientError.requestFailed("This macOS profile is missing its bundled Signal standards state.")
                    }
                    guard remoteUser.signalBundle != nil else {
                        throw RelayClientError.requestFailed("\(remoteUser.displayName) does not currently advertise a Signal pre-key bundle on the relay.")
                    }

                    return PreparedThreadCreation(
                        request: ThreadCreateRequest(
                            createdAt: createdAt,
                            envelopes: [],
                            groupState: nil,
                            id: threadId,
                            initialRatchetPublicJwk: nil,
                            mlsBootstrap: nil,
                            participantHandles: participantHandles,
                            protocol: protocolName,
                            title: ""
                        ),
                        localThreadRecord: ThreadStoreRecord(
                            bootstrapState: nil,
                            currentState: nil,
                            groupTreeState: nil,
                            lastProcessedMessageId: nil,
                            localTitle: localThreadTitle.isEmpty ? nil : localThreadTitle,
                            messageCache: [:],
                            pendingSentStates: [:],
                            processedMessageCount: 0,
                            protocolField: protocolName,
                            standardsMlsThreadState: nil,
                            standardsSignalPeerUserId: remoteUser.id
                        ),
                        protocolName: protocolName,
                        threadId: threadId,
                        updatedIdentity: nil
                    )
                case "mls-rfc9420-v1":
                    guard participants.count >= 3 else {
                        throw RelayClientError.requestFailed("MLS group threads require at least three participants.")
                    }
                    guard identity.standardsSignalState != nil, identity.standardsSignalBundle != nil else {
                        throw RelayClientError.requestFailed("This macOS profile is missing the local Signal standards state required for group fanout compatibility.")
                    }
                    let remoteParticipants = participants
                        .compactMap { participantsById[$0] }
                        .filter { $0.id != identity.id }
                    if let missingSignal = remoteParticipants.first(where: { $0.signalBundle == nil }) {
                        throw RelayClientError.requestFailed("\(missingSignal.displayName) does not currently advertise a Signal bundle required for compatible group fanout.")
                    }
                    let canUseNativeMls =
                        identity.standardsMlsState != nil &&
                        remoteParticipants.allSatisfy { $0.mlsKeyPackage != nil }
                    if canUseNativeMls {
                        let participantKeyPackages = remoteParticipants.reduce(into: [String: PublicMlsKeyPackage]()) { partial, participant in
                            if let package = participant.mlsKeyPackage {
                                partial[participant.id] = package
                            }
                        }
                        guard let localMlsState = identity.standardsMlsState else {
                            throw RelayClientError.requestFailed("This macOS profile is missing its MLS account state.")
                        }
                        let created = try StandardsCoreBridge.mlsCreateGroup(
                            creatorMlsState: localMlsState,
                            creatorUserId: identity.id,
                            participantKeyPackages: participantKeyPackages,
                            participantUserIds: participants,
                            threadId: threadId
                        )
                        let updatedIdentity = identity.updatingStandards(mlsState: created.creatorMlsState)

                        return PreparedThreadCreation(
                            request: ThreadCreateRequest(
                                createdAt: createdAt,
                                envelopes: [],
                                groupState: nil,
                                id: threadId,
                                initialRatchetPublicJwk: nil,
                                mlsBootstrap: created.threadBootstrap,
                                participantHandles: participantHandles,
                                protocol: protocolName,
                                title: ""
                            ),
                            localThreadRecord: ThreadStoreRecord(
                                bootstrapState: nil,
                                currentState: nil,
                                groupTreeState: nil,
                                lastProcessedMessageId: nil,
                                localTitle: localThreadTitle.isEmpty ? nil : localThreadTitle,
                                messageCache: [:],
                                pendingSentStates: [:],
                                processedMessageCount: 0,
                                protocolField: protocolName,
                                standardsMlsThreadState: created.threadState,
                                standardsSignalPeerUserId: nil
                            ),
                            protocolName: protocolName,
                            threadId: threadId,
                            updatedIdentity: updatedIdentity
                        )
                    }

                    let fanoutBootstrap = RelayMlsBootstrap(
                        ciphersuite: Self.mlsFanoutCiphersuite,
                        groupId: "\(Self.mlsFanoutGroupPrefix)\(threadId)",
                        welcomes: remoteParticipants.map { participant in
                            RelayMlsWelcomeEnvelope(
                                toUserId: participant.id,
                                welcome: Data("fanout:\(threadId):\(participant.id):\(createdAt)".utf8).base64EncodedString()
                            )
                        }
                    )
                    return PreparedThreadCreation(
                        request: ThreadCreateRequest(
                            createdAt: createdAt,
                            envelopes: [],
                            groupState: nil,
                            id: threadId,
                            initialRatchetPublicJwk: nil,
                            mlsBootstrap: fanoutBootstrap,
                            participantHandles: participantHandles,
                            protocol: protocolName,
                            title: ""
                        ),
                        localThreadRecord: ThreadStoreRecord(
                            bootstrapState: nil,
                            currentState: nil,
                            groupTreeState: nil,
                            lastProcessedMessageId: nil,
                            localTitle: localThreadTitle.isEmpty ? nil : localThreadTitle,
                            messageCache: [:],
                            pendingSentStates: [:],
                            processedMessageCount: 0,
                            protocolField: protocolName,
                            standardsMlsThreadState: nil,
                            standardsSignalPeerUserId: nil
                        ),
                        protocolName: protocolName,
                        threadId: threadId,
                        updatedIdentity: nil
                    )
                default:
                    let roomKey = NotrusCrypto.randomRoomKey()
                    let envelopes = try participants.map { participantId in
                        guard let participant = participantsById[participantId] else {
                            throw RelayClientError.requestFailed("A selected participant is missing from the relay directory.")
                        }

                        return try NotrusCrypto.wrapRoomKeyForRecipient(
                            createdAt: createdAt,
                            fromUserId: identity.id,
                            recipientEncryptionPublicJwk: participant.encryptionPublicJwk,
                            roomKey: roomKey,
                            senderEncryptionRepresentation: identity.encryptionRepresentation,
                            senderSigningRepresentation: identity.signingRepresentation,
                            threadId: participants.count == 2 ? threadId : "\(threadId):epoch:1",
                            toUserId: participantId
                        )
                    }

                    var initialRatchetPublicJwk: JWK? = nil
                    var groupState: RelayGroupState? = nil
                    var localThreadRecord: ThreadStoreRecord? = nil

                    if participants.count == 2 {
                        guard let remoteUser = participants.compactMap({ participantsById[$0] }).first(where: { $0.id != identity.id }) else {
                            throw RelayClientError.requestFailed("Pairwise threads require exactly one remote participant.")
                        }
                        guard try NotrusCrypto.verifySignedPrekeyRecord(remoteUser) else {
                            throw NativeProtocolError.invalidPrekey
                        }
                        guard let prekeyPublicJwk = remoteUser.prekeyPublicJwk else {
                            throw NativeProtocolError.invalidPrekey
                        }

                        let creatorState = try NotrusCrypto.createPairwiseCreatorThreadState(
                            creatorId: identity.id,
                            recipientId: remoteUser.id,
                            recipientPrekeyPublicJwk: prekeyPublicJwk,
                            roomKey: roomKey,
                            threadId: threadId
                        )

                        initialRatchetPublicJwk = creatorState.localRatchetPublicJwk
                        localThreadRecord = ThreadStoreRecord(
                            bootstrapState: creatorState,
                            currentState: creatorState,
                            groupTreeState: nil,
                            lastProcessedMessageId: nil,
                            localTitle: localThreadTitle.isEmpty ? nil : localThreadTitle,
                            messageCache: [:],
                            pendingSentStates: [:],
                            processedMessageCount: 0,
                            protocolField: protocolName,
                            standardsMlsThreadState: nil,
                            standardsSignalPeerUserId: nil
                        )
                    } else {
                        let initialState = try NotrusCrypto.createGroupTreeThreadState(
                            participantIds: participants,
                            roomKey: roomKey,
                            threadId: threadId
                        )
                        groupState = RelayGroupState(
                            epoch: initialState.currentEpoch,
                            participantIds: initialState.memberIds,
                            transcriptHash: initialState.transcriptHash ?? "",
                            treeHash: initialState.treeHash ?? ""
                        )
                        localThreadRecord = ThreadStoreRecord(
                            bootstrapState: nil,
                            currentState: nil,
                            groupTreeState: initialState,
                            lastProcessedMessageId: nil,
                            localTitle: localThreadTitle.isEmpty ? nil : localThreadTitle,
                            messageCache: [:],
                            pendingSentStates: [:],
                            processedMessageCount: 0,
                            protocolField: protocolName,
                            standardsMlsThreadState: nil,
                            standardsSignalPeerUserId: nil
                        )
                    }

                    return PreparedThreadCreation(
                        request: ThreadCreateRequest(
                            createdAt: createdAt,
                            envelopes: envelopes,
                            groupState: groupState,
                            id: threadId,
                            initialRatchetPublicJwk: initialRatchetPublicJwk,
                            mlsBootstrap: nil,
                            participantHandles: participantHandles,
                            protocol: protocolName,
                            title: ""
                        ),
                        localThreadRecord: localThreadRecord,
                        protocolName: protocolName,
                        threadId: threadId,
                        updatedIdentity: nil
                    )
                }
            }

            await applyPrivacyDelayIfEnabled(.interactive)
            _ = try await currentRelayClient.createThread(prepared.request)

            composePresented = false
            if let updatedIdentity = prepared.updatedIdentity {
                try persistCurrentIdentity(updatedIdentity)
            }
            if let localThreadRecord = prepared.localThreadRecord {
                threadRecords[prepared.threadId] = localThreadRecord
                try persistThreadStore()
            }
            try await sync()
            selectedThreadID = prepared.threadId
            statusMessage = "Created a native thread using \(NotrusProtocolCatalog.spec(for: prepared.protocolName).label)."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func sendMessage() async {
        guard
            let currentIdentity,
            let thread = selectedThread
        else {
            return
        }

        let text = draftText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty || !pendingAttachments.isEmpty else {
            return
        }

        if selectedThreadRequiresReverification {
            errorMessage = "This conversation has a pending identity-key change. Verify the new safety number before sending."
            return
        }

        if selectedThreadContainsBlockedContact {
            errorMessage = "This conversation includes a blocked contact on this Mac. Unblock the contact before sending."
            return
        }

        if !transparency.chainValid {
            if transparencyWarningsAreResettable {
                await resetTransparencyTrust()
            }
            guard transparency.chainValid else {
                errorMessage = transparencyWarningsAreResettable
                    ? "Transparency verification still needs attention after refreshing this Mac's trust pins."
                    : "Transparency verification needs attention before this Mac sends more ciphertext."
                return
            }
        }

        let protocolName = thread.rawThread.protocolField ?? "static-room-v1"
        let protocolSpec = NotrusProtocolCatalog.spec(for: protocolName)
        guard !isProtocolBlocked(protocolName) else {
            errorMessage = "\(protocolSpec.label) is blocked by the active standards policy. This conversation stays visible for migration work, but sending is disabled until a standards-based replacement exists."
            return
        }

        if !pendingAttachments.isEmpty && !["signal-pqxdh-double-ratchet-v1", "mls-rfc9420-v1"].contains(protocolName) {
            errorMessage = "Encrypted attachments currently require the standards-based Signal or MLS production path."
            return
        }

        let attachmentsToSend = pendingAttachments
        draftText = ""
        pendingAttachments = []
        statusMessage = attachmentsToSend.isEmpty
            ? "Sending encrypted message from this Mac..."
            : "Sending encrypted message. Attachment transfer will continue in the background."
        errorMessage = nil

        do {
            await applyPrivacyDelayIfEnabled(.delivery)
            var attachments: [SecureAttachmentReference] = []
            var backgroundUploads: [PendingAttachmentChunkUpload] = []
            var route = try routingState(for: thread)
            attachments.reserveCapacity(attachmentsToSend.count)
            for draft in attachmentsToSend {
                if draft.byteLength > 0 && draft.byteLength <= NotrusCrypto.legacyInlineAttachmentMaxBytes {
                    let data = try Data(contentsOf: draft.url)
                    let sealed = try NotrusCrypto.sealAttachment(
                        data: data,
                        fileName: draft.fileName,
                        mediaType: draft.mediaType,
                        senderId: currentIdentity.id,
                        threadId: thread.id
                    )
                    route = try await uploadAttachmentManifestWithRefresh(
                        thread: thread,
                        route: route,
                        attachment: sealed.request.relayTransportForm()
                    )
                    attachments.append(sealed.reference)
                    continue
                }

                let tempDirectory = FileManager.default.temporaryDirectory
                    .appendingPathComponent("notrus-attachment-chunks")
                    .appendingPathComponent(UUID().uuidString.lowercased())
                do {
                    let sealed = try NotrusCrypto.sealAttachmentToChunkFiles(
                        url: draft.url,
                        declaredByteLength: draft.byteLength,
                        outputDirectory: tempDirectory,
                        fileName: draft.fileName,
                        mediaType: draft.mediaType,
                        senderId: currentIdentity.id,
                        threadId: thread.id
                    )
                    route = try await uploadAttachmentManifestWithRefresh(
                        thread: thread,
                        route: route,
                        attachment: sealed.request.relayTransportForm()
                    )
                    attachments.append(sealed.reference)
                    backgroundUploads.append(
                        PendingAttachmentChunkUpload(
                            attachmentId: sealed.reference.id,
                            chunkFiles: sealed.chunkFiles.sorted(by: { $0.descriptor.index < $1.descriptor.index }),
                            initialMailboxHandle: route.mailboxHandle,
                            initialDeliveryCapability: route.deliveryCapability,
                            tempDirectory: tempDirectory,
                            threadId: thread.id
                        )
                    )
                } catch {
                    try? FileManager.default.removeItem(at: tempDirectory)
                    if error.localizedDescription.localizedCaseInsensitiveContains("Encrypted attachments must include") {
                        throw RelayClientError.requestFailed("This relay is still running the old attachment API. Restart/update the relay before sending attachments above \(NotrusCrypto.legacyInlineAttachmentMaxBytes / (1024 * 1024)) MB.")
                    }
                    throw error
                }
            }

            let payload = MessagePayload(
                attachments: attachments,
                cover: nil,
                epochCommit: nil,
                padding: nil,
                text: text
            )
            let sendIdentity = self.currentIdentity ?? currentIdentity
            switch thread.rawThread.protocolField ?? "static-room-v1" {
            case "signal-pqxdh-double-ratchet-v1":
                try await sendStandardsSignalMessage(thread: thread, identity: sendIdentity, payload: payload, deliveryRoute: route)
            case "mls-rfc9420-v1":
                try await sendStandardsMlsMessage(thread: thread, identity: sendIdentity, payload: payload, deliveryRoute: route)
            case "pairwise-v2":
                try await sendPairwiseMessage(thread: thread, identity: sendIdentity, payload: payload)
            case "group-tree-v3":
                try await sendGroupTreeMessage(thread: thread, identity: sendIdentity, payload: payload)
            default:
                try await sendStaticMessage(thread: thread, identity: sendIdentity, text: text)
            }
            statusMessage = backgroundUploads.isEmpty
                ? "Encrypted message sent from this Mac."
                : "Encrypted message sent. Uploading attachment chunks in the background."
            startAttachmentChunkUploads(backgroundUploads)
            try await sync()
        } catch {
            errorMessage = error.localizedDescription
            if draftText.isEmpty && pendingAttachments.isEmpty {
                draftText = text
                pendingAttachments = attachmentsToSend
            }
        }
    }

    func deleteCurrentIdentity() async {
        guard let identity = currentIdentity else {
            return
        }
        await deleteIdentity(identity.id)
    }

    func deleteIdentity(_ userId: String) async {
        guard let identity = localProfiles.first(where: { $0.id == userId }) else {
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Confirm local device authentication before deleting this local Notrus profile from this Mac."
            )
            refreshUnlockedDeviceSessionMetadata()
            let deletingCurrentIdentity = currentIdentity?.id == identity.id
            if deletingCurrentIdentity {
                try await ensureRelaySession(for: identity)
                _ = try await currentRelayClient.deleteAccount()
                relaySession = nil
            }
            try threadStateStore.deleteRecords(for: identity.id)
            try securityStateStore.deleteState(for: identity.id)
            _ = try identityStore.deleteIdentity(userId: identity.id)
            try reloadLocalProfiles()
            clearRemoteWorkspace()

            if currentIdentity != nil {
                try await registerAndSync()
                statusMessage = "Removed \(identity.displayName)'s profile and switched to the next account."
            } else {
                statusMessage = deletingCurrentIdentity
                    ? "Deleted the last Notrus profile from this Mac and deactivated its relay account."
                    : "Removed the last local Notrus profile from this Mac."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func rotateCurrentIdentityKeys() async {
        guard let identity = currentIdentity else {
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            _ = try await deviceSecretStore.reauthenticateInteractively(
                reason: "Confirm local device authentication before rotating this account's identity keys and publishing an account reset."
            )
            refreshUnlockedDeviceSessionMetadata()
            let rotatedBase = try await NativeExecution.run {
                try NotrusCrypto.rotatedIdentity(from: identity)
            }
            let standards = try await NativeExecution.run {
                try StandardsCoreBridge.createIdentity(
                    displayName: identity.displayName,
                    threadUserId: identity.id,
                    username: identity.username
                )
            }
            let rotatedIdentity = rotatedBase.updatingStandards(
                mlsKeyPackage: standards.mlsKeyPackage,
                mlsState: standards.mlsState,
                signalBundle: standards.signalBundle,
                signalState: standards.signalState
            )
            let createdAt = NotrusCrypto.isoNow()
            let currentDevice = try await NativeExecution.run {
                try self.deviceSecretStore.deviceDescriptor(
                    reason: "Approve the linked-device signature for this account reset from this Mac."
                )
            }
            currentDeviceDescriptor = currentDevice
            let unsignedRequest = AccountResetRequest(
                createdAt: createdAt,
                device: currentDevice,
                displayName: rotatedIdentity.displayName,
                encryptionPublicJwk: rotatedIdentity.encryptionPublicJwk,
                fingerprint: rotatedIdentity.fingerprint,
                mlsKeyPackage: rotatedIdentity.standardsMlsKeyPackage,
                prekeyCreatedAt: rotatedIdentity.prekeyCreatedAt,
                prekeyFingerprint: rotatedIdentity.prekeyFingerprint,
                prekeyPublicJwk: rotatedIdentity.prekeyPublicJwk,
                prekeySignature: rotatedIdentity.prekeySignature,
                recoveryFingerprint: rotatedIdentity.recoveryFingerprint,
                recoveryPublicJwk: rotatedIdentity.recoveryPublicJwk,
                recoverySignature: "",
                signalBundle: rotatedIdentity.standardsSignalBundle,
                signingPublicJwk: rotatedIdentity.signingPublicJwk,
                userId: rotatedIdentity.id,
                username: rotatedIdentity.username
            )
            let recoverySignature = try await NativeExecution.run {
                try NotrusCrypto.signAccountReset(unsignedRequest, recoveryRepresentation: identity.recoveryRepresentation)
            }
            let signedRequest = AccountResetRequest(
                createdAt: unsignedRequest.createdAt,
                device: unsignedRequest.device,
                displayName: unsignedRequest.displayName,
                encryptionPublicJwk: unsignedRequest.encryptionPublicJwk,
                fingerprint: unsignedRequest.fingerprint,
                mlsKeyPackage: unsignedRequest.mlsKeyPackage,
                prekeyCreatedAt: unsignedRequest.prekeyCreatedAt,
                prekeyFingerprint: unsignedRequest.prekeyFingerprint,
                prekeyPublicJwk: unsignedRequest.prekeyPublicJwk,
                prekeySignature: unsignedRequest.prekeySignature,
                recoveryFingerprint: unsignedRequest.recoveryFingerprint,
                recoveryPublicJwk: unsignedRequest.recoveryPublicJwk,
                recoverySignature: recoverySignature,
                signalBundle: unsignedRequest.signalBundle,
                signingPublicJwk: unsignedRequest.signingPublicJwk,
                userId: unsignedRequest.userId,
                username: unsignedRequest.username
            )

            let response = try await currentRelayClient.resetAccount(signedRequest)
            let mergedIdentity = mergeRegisteredIdentity(rotatedIdentity, registered: response.user)
            relaySession = response.session
            currentUser = response.user
            linkedDevices = (response.devices ?? []).sorted { $0.updatedAt > $1.updatedAt }
            linkedDeviceEvents = (response.deviceEvents ?? []).sorted { $0.createdAt > $1.createdAt }
            threadRecords = [:]
            clearRemoteWorkspace(preserveRelaySession: true)
            try persistCurrentIdentity(mergedIdentity)
            try persistThreadStore()
            try await sync()
            statusMessage = "Rotated this account's identity keys and published a recovery-authorized account reset to the relay."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func verifyContact(_ userId: String) async {
        guard var record = contactSecurityState.contacts[userId] else {
            return
        }

        let now = NotrusCrypto.isoNow()
        let wasChanged = record.status == .changed

        do {
            if
                wasChanged,
                let identity = currentIdentity
            {
                currentIdentity = try await resetSignalPeerForFreshDirectChat(identity: identity, remoteUserId: userId)
            }

            record.trustedFingerprint = record.observedFingerprint
            record.trustedPrekeyFingerprint = record.observedPrekeyFingerprint
            record.lastVerifiedAt = now
            record.verificationMethod = "out-of-band"
            record.status = .verified
            contactSecurityState.contacts[userId] = record
            contactSecurityState.events = contactSecurityState.events.map { event in
                guard event.userId == userId, event.requiresAction, event.dismissedAt == nil else {
                    return event
                }
                var updated = event
                updated.dismissedAt = now
                return updated
            }

            try persistSecurityState()
            if wasChanged {
                try await sync()
                statusMessage = "Verified \(record.displayName)'s new safety number, kept local chat history, and republished fresh secure-session keys."
            } else {
                statusMessage = "Marked \(record.displayName)'s current safety number as verified on this Mac."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func dismissSecurityEvent(_ eventId: String) {
        let now = NotrusCrypto.isoNow()
        contactSecurityState.events = contactSecurityState.events.map { event in
            guard event.id == eventId else {
                return event
            }
            var updated = event
            updated.dismissedAt = now
            return updated
        }

        do {
            try persistSecurityState()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func contactTrust(for userId: String) -> ContactTrustRecord? {
        contactSecurityState.contacts[userId]
    }

    func isContactLocallyDeleted(_ userId: String) -> Bool {
        contactSecurityState.contacts[userId]?.deletedAt != nil
    }

    func isContactBlocked(_ userId: String) -> Bool {
        contactSecurityState.contacts[userId]?.blockedAt != nil
    }

    func blockContact(_ userId: String) {
        guard var record = contactSecurityState.contacts[userId] else {
            return
        }
        guard record.blockedAt == nil else {
            return
        }

        record.blockedAt = NotrusCrypto.isoNow()
        contactSecurityState.contacts[userId] = record
        do {
            try persistSecurityState()
            statusMessage = "Blocked \(record.displayName) on this Mac. New threads and sends to that contact are now disabled locally."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func unblockContact(_ userId: String) {
        guard var record = contactSecurityState.contacts[userId] else {
            return
        }
        guard record.blockedAt != nil else {
            return
        }

        record.blockedAt = nil
        contactSecurityState.contacts[userId] = record
        do {
            try persistSecurityState()
            statusMessage = "Unblocked \(record.displayName) on this Mac."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deleteLocalContact(_ userId: String) {
        guard var record = contactSecurityState.contacts[userId] else {
            return
        }

        record.deletedAt = NotrusCrypto.isoNow()
        record.blockedAt = nil
        contactSecurityState.contacts[userId] = record
        contactSecurityState.events.removeAll { $0.userId == userId }
        directorySearchResults.removeAll { $0.id == userId }
        do {
            try persistSecurityState()
            statusMessage = "Deleted \(record.displayName)'s local contact record from this Mac."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deleteConversationLocally(_ threadId: String) async {
        guard var record = threadRecords[threadId] else {
            return
        }

        let purgeAt = NotrusCrypto.isoNow()
        let existingThread = (threads + archivedThreads).first(where: { $0.id == threadId })
        let currentMessageCount = existingThread?.rawThread.messages.count ?? 0
        record.markLocalHistoryDeleted(
            purgedAt: purgeAt,
            currentMessageCount: currentMessageCount,
            lastMessageId: existingThread?.rawThread.messages.last?.id
        )
        threadRecords[threadId] = record
        lastSentReadReceiptByThread.removeValue(forKey: threadId)
        threads.removeAll { $0.id == threadId }
        archivedThreads.removeAll { $0.id == threadId }
        if selectedThreadID == threadId {
            selectedThreadID = nil
            draftText = ""
            pendingAttachments = []
        }

        do {
            try persistThreadStore()
            statusMessage = "Deleted local message history. The secure session was kept, and new messages will reopen this chat."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func archiveConversation(_ threadId: String) async {
        guard var record = threadRecords[threadId] else {
            return
        }
        guard !isLocallyDeleted(record) else {
            errorMessage = "This conversation's older local history is deleted. Open the contact again before changing archive state."
            return
        }
        record.hiddenAt = record.hiddenAt ?? NotrusCrypto.isoNow()
        threadRecords[threadId] = record
        if let thread = threads.first(where: { $0.id == threadId }) {
            threads.removeAll { $0.id == threadId }
            archivedThreads.removeAll { $0.id == threadId }
            archivedThreads.append(thread)
            archivedThreads.sort(by: sortConversationThreads)
        }
        if selectedThreadID == threadId {
            selectedThreadID = nil
            draftText = ""
            pendingAttachments = []
        }
        do {
            try persistThreadStore()
            statusMessage = "Archived this conversation on this Mac."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func restoreConversation(_ threadId: String) async {
        guard var record = threadRecords[threadId] else {
            return
        }
        guard !isLocallyDeleted(record) else {
            errorMessage = "This conversation's older local history is deleted. Open the contact again to keep using the preserved secure session."
            return
        }
        record.hiddenAt = nil
        threadRecords[threadId] = record
        if let thread = archivedThreads.first(where: { $0.id == threadId }) {
            archivedThreads.removeAll { $0.id == threadId }
            threads.removeAll { $0.id == threadId }
            threads.append(thread)
            threads.sort(by: sortConversationThreads)
        }
        selectedThreadID = threadId
        do {
            try persistThreadStore()
            try await sync()
            selectedThreadID = threadId
            statusMessage = "Restored this conversation."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func toggleConversationMuted(_ threadId: String) {
        guard var record = threadRecords[threadId] else {
            return
        }
        record.mutedAt = record.mutedAt == nil ? NotrusCrypto.isoNow() : nil
        threadRecords[threadId] = record
        do {
            try persistThreadStore()
            statusMessage = record.mutedAt == nil ? "Unmuted conversation notifications." : "Muted conversation notifications."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func resetConversationSession(_ threadId: String) async {
        guard
            let identity = currentIdentity,
            let record = threadRecords[threadId],
            let remoteUserId = record.standardsSignalPeerUserId
        else {
            errorMessage = "Only direct chats with local secure-message state can reset their secure session."
            return
        }
        do {
            let refreshedIdentity = try await resetSignalPeerForFreshDirectChat(identity: identity, remoteUserId: remoteUserId)
            currentIdentity = refreshedIdentity
            statusMessage = "Reset and republished this Mac's secure-session pre-key bundle. Existing local messages were kept."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deleteMessageLocally(threadId: String, messageId: String) {
        guard let existingThread = threads.first(where: { $0.id == threadId }) else {
            return
        }
        var record = threadRecords[threadId] ?? ThreadStoreRecord(protocolField: existingThread.rawThread.protocolField ?? "static-room-v1")
        let cached = record.messageCache[messageId]
        record.messageCache[messageId] = CachedMessageState(
            attachments: cached?.attachments ?? [],
            body: cached?.body ?? "",
            editedAt: cached?.editedAt,
            hidden: true,
            status: cached?.status ?? "deleted-local"
        )
        threadRecords[threadId] = record
        let visibleMessages = existingThread.messages.filter { $0.id != messageId }
        if let index = threads.firstIndex(where: { $0.id == threadId }) {
            threads[index] = ConversationThread(
                id: existingThread.id,
                title: existingThread.title,
                protocolLabel: existingThread.protocolLabel,
                participants: existingThread.participants,
                rawThread: existingThread.rawThread,
                messages: visibleMessages,
                warning: existingThread.warning,
                supported: existingThread.supported
            )
        }

        do {
            try persistThreadStore()
            statusMessage = "Deleted one local message from this Mac."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func editMessage(threadId: String, messageId: String, newBody: String) async {
        guard
            let identity = currentIdentity,
            let thread = (threads + archivedThreads).first(where: { $0.id == threadId }),
            let message = thread.messages.first(where: { $0.id == messageId })
        else {
            return
        }

        let trimmed = newBody.trimmingCharacters(in: .whitespacesAndNewlines)
        guard message.senderId == identity.id, !trimmed.isEmpty else {
            errorMessage = "Only your own non-empty Notrus messages can be edited."
            return
        }

        beginBlockingBusy("Encrypting message edit...")
        defer { endBlockingBusy() }

        do {
            let payload = MessagePayload(
                attachments: [],
                cover: nil,
                epochCommit: nil,
                padding: nil,
                text: trimmed
            )
            switch thread.rawThread.protocolField ?? "static-room-v1" {
            case "signal-pqxdh-double-ratchet-v1":
                try await editStandardsSignalMessage(thread: thread, identity: identity, targetMessageId: messageId, payload: payload)
            case "mls-rfc9420-v1":
                try await editStandardsMlsMessage(thread: thread, identity: identity, targetMessageId: messageId, payload: payload)
            default:
                throw RelayClientError.requestFailed("This protocol does not support message edits on this Mac yet.")
            }
            try await sync()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deleteMessageForEveryone(threadId: String, messageId: String) async {
        guard
            let identity = currentIdentity,
            let thread = (threads + archivedThreads).first(where: { $0.id == threadId }),
            let message = thread.messages.first(where: { $0.id == messageId })
        else {
            return
        }

        guard message.senderId == identity.id else {
            errorMessage = "Only your own messages can be deleted for everyone."
            return
        }

        beginBlockingBusy("Deleting message for everyone...")
        defer { endBlockingBusy() }

        do {
            let route = try routingState(for: thread)
            _ = try await currentRelayClient.deleteMessageForEveryone(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                messageId: messageId,
                deletedAt: NotrusCrypto.isoNow()
            )
            var record = threadRecords[thread.id] ?? ThreadStoreRecord(protocolField: thread.rawThread.protocolField ?? "static-room-v1")
            let existing = record.messageCache[messageId]
            record.messageCache[messageId] = CachedMessageState(
                attachments: [],
                body: "Message deleted",
                hidden: existing?.hidden ?? false,
                status: "deleted-everyone"
            )
            threadRecords[thread.id] = record
            try persistThreadStore()
            statusMessage = "Deleted message for everyone."
            try await sync()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func sendReadReceiptForSelectedThread() async {
        guard let thread = selectedThread else {
            return
        }
        await sendReadReceiptIfNeeded(for: thread)
    }

    private func sendReadReceiptIfNeeded(for thread: ConversationThread) async {
        guard sendReadReceiptsToOthers, let identity = currentIdentity else {
            return
        }
        guard let latestRemoteMessage = thread.rawThread.messages.last(where: { $0.senderId != identity.id }) else {
            return
        }
        guard lastSentReadReceiptByThread[thread.id] != latestRemoteMessage.id else {
            return
        }
        guard
            let mailboxHandle = thread.rawThread.mailboxHandle,
            let deliveryCapability = thread.rawThread.deliveryCapability,
            !mailboxHandle.isEmpty,
            !deliveryCapability.isEmpty
        else {
            return
        }

        do {
            _ = try await currentRelayClient.postReadReceipt(
                mailboxHandle: mailboxHandle,
                deliveryCapability: deliveryCapability,
                receipt: ReadReceiptRequest(
                    lastReadMessageId: latestRemoteMessage.id,
                    readAt: NotrusCrypto.isoNow()
                )
            )
            lastSentReadReceiptByThread[thread.id] = latestRemoteMessage.id
        } catch {
            // Read receipts must never block message sync or make the chat feel broken.
        }
    }

    func reportContact(_ userId: String, reason: String = "abuse-or-spam") async {
        guard let identity = currentIdentity else {
            return
        }
        guard let record = contactSecurityState.contacts[userId] else {
            return
        }

        let relevantThread = threads.first { thread in
            thread.participants.contains(where: { $0.id == identity.id }) &&
            thread.participants.contains(where: { $0.id == userId })
        }
        let messageIds = Array(relevantThread?.messages.suffix(10).map(\.id) ?? [])

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let response = try await currentRelayClient.reportAbuse(
                AbuseReportRequest(
                    createdAt: NotrusCrypto.isoNow(),
                    messageIds: messageIds,
                    reason: reason,
                    reporterId: identity.id,
                    targetUserId: userId,
                    threadId: relevantThread?.id
                )
            )
            statusMessage = "Submitted a minimal-evidence abuse report for \(record.displayName) as \(response.reportId)."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func safetyNumber(for userId: String) -> String? {
        guard
            let identity = currentIdentity,
            let record = contactSecurityState.contacts[userId]
        else {
            return nil
        }

        let source = [identity.fingerprint, record.observedFingerprint].sorted().joined(separator: ":")
        let digest = SHA256.hash(data: Data(source.utf8))
            .compactMap { String(format: "%02x", $0) }
            .joined()
        return stride(from: 0, to: digest.count, by: 4)
            .map { offset in
                let start = digest.index(digest.startIndex, offsetBy: offset)
                let end = digest.index(start, offsetBy: min(4, digest.distance(from: start, to: digest.endIndex)))
                return String(digest[start..<end])
            }
            .joined(separator: " ")
    }

    func saveAttachment(_ reference: SecureAttachmentReference, in thread: ConversationThread) async {
        guard currentIdentity != nil else {
            return
        }

        errorMessage = nil
        statusMessage = "Decrypting and saving attachment on this Mac..."

        do {
            var route = try routingState(for: thread)
            let encrypted: RelayAttachment
            do {
                encrypted = try await currentRelayClient.fetchAttachment(
                    mailboxHandle: route.mailboxHandle,
                    deliveryCapability: route.deliveryCapability,
                    attachmentId: reference.id
                )
            } catch {
                guard shouldRefreshMailboxCapability(error) else {
                    throw error
                }
                route = try await refreshAttachmentRoute(threadID: thread.id, fallback: route)
                encrypted = try await currentRelayClient.fetchAttachment(
                    mailboxHandle: route.mailboxHandle,
                    deliveryCapability: route.deliveryCapability,
                    attachmentId: reference.id
                )
            }
            if encrypted.transport == NotrusCrypto.attachmentChunkedTransport {
                try NotrusCrypto.verifyChunkedManifest(encrypted, reference: reference)
                let destinationURL = try AttachmentGateway.destinationURL(for: reference)
                try? FileManager.default.removeItem(at: destinationURL)
                FileManager.default.createFile(atPath: destinationURL.path, contents: nil)
                let handle = try FileHandle(forWritingTo: destinationURL)
                defer { try? handle.close() }
                for descriptor in encrypted.chunks.sorted(by: { $0.index < $1.index }) {
                    let chunk: AttachmentChunkRecord
                    do {
                        chunk = try await currentRelayClient.fetchAttachmentChunk(
                            mailboxHandle: route.mailboxHandle,
                            deliveryCapability: route.deliveryCapability,
                            attachmentId: reference.id,
                            index: descriptor.index
                        )
                    } catch {
                        guard shouldRefreshMailboxCapability(error) else {
                            throw error
                        }
                        route = try await refreshAttachmentRoute(threadID: thread.id, fallback: route)
                        chunk = try await currentRelayClient.fetchAttachmentChunk(
                            mailboxHandle: route.mailboxHandle,
                            deliveryCapability: route.deliveryCapability,
                            attachmentId: reference.id,
                            index: descriptor.index
                        )
                    }
                    try handle.write(contentsOf: NotrusCrypto.openAttachmentChunk(chunk, manifest: encrypted, reference: reference))
                }
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destinationURL.path)
            } else {
                let data = try NotrusCrypto.openAttachment(encrypted, reference: reference)
                try AttachmentGateway.saveAttachment(data: data, reference: reference)
            }
            statusMessage = "Saved decrypted attachment to the location you chose."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func uploadAttachmentManifestWithRefresh(
        thread: ConversationThread,
        route: (mailboxHandle: String, deliveryCapability: String),
        attachment: AttachmentUploadRequest
    ) async throws -> (mailboxHandle: String, deliveryCapability: String) {
        do {
            _ = try await currentRelayClient.uploadAttachment(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                attachment: attachment
            )
            return route
        } catch {
            guard shouldRefreshMailboxCapability(error) else {
                throw error
            }
            let refreshedRoute = try await refreshAttachmentRoute(threadID: thread.id, fallback: route)
            _ = try await currentRelayClient.uploadAttachment(
                mailboxHandle: refreshedRoute.mailboxHandle,
                deliveryCapability: refreshedRoute.deliveryCapability,
                attachment: attachment
            )
            return refreshedRoute
        }
    }

    private func startAttachmentChunkUploads(_ uploads: [PendingAttachmentChunkUpload]) {
        guard !uploads.isEmpty else {
            return
        }
        Task {
            for upload in uploads {
                do {
                    try await uploadAttachmentChunksWithRefresh(upload)
                } catch {
                    errorMessage = error.localizedDescription
                    statusMessage = "Attachment upload failed. Sync and retry if the recipient cannot download it."
                }
            }
        }
    }

    private func uploadAttachmentChunksWithRefresh(_ upload: PendingAttachmentChunkUpload) async throws {
        var route = (
            mailboxHandle: upload.initialMailboxHandle,
            deliveryCapability: upload.initialDeliveryCapability
        )
        defer { try? FileManager.default.removeItem(at: upload.tempDirectory) }
        for chunkFile in upload.chunkFiles.sorted(by: { $0.descriptor.index < $1.descriptor.index }) {
            let chunkURL = chunkFile.url
            let chunk = try await Task.detached(priority: .utility) {
                try JSONDecoder().decode(AttachmentChunkRecord.self, from: Data(contentsOf: chunkURL))
            }.value
            do {
                _ = try await currentRelayClient.uploadAttachmentChunk(
                    mailboxHandle: route.mailboxHandle,
                    deliveryCapability: route.deliveryCapability,
                    attachmentId: upload.attachmentId,
                    chunk: chunk
                )
            } catch {
                guard shouldRefreshMailboxCapability(error) else {
                    throw error
                }
                route = try await refreshAttachmentRoute(threadID: upload.threadId, fallback: route)
                _ = try await currentRelayClient.uploadAttachmentChunk(
                    mailboxHandle: route.mailboxHandle,
                    deliveryCapability: route.deliveryCapability,
                    attachmentId: upload.attachmentId,
                    chunk: chunk
                )
            }
        }

        statusMessage = "Attachment upload finished."
        errorMessage = nil
    }

    private func refreshAttachmentRoute(
        threadID: String,
        fallback: (mailboxHandle: String, deliveryCapability: String)
    ) async throws -> (mailboxHandle: String, deliveryCapability: String) {
        try await sync(automatic: true)
        if let refreshedThread = (threads + archivedThreads).first(where: { $0.id == threadID }) {
            return try routingState(for: refreshedThread)
        }
        return fallback
    }

    private func shouldRefreshMailboxCapability(_ error: Error) -> Bool {
        let message = error.localizedDescription.lowercased()
        return message.contains("capability") ||
            message.contains("expired") ||
            message.contains("mailbox") ||
            message.contains("session expired") ||
            message.contains("http 401") ||
            message.contains("http 403")
    }

    private func encodeStandardsPayload(_ payload: MessagePayload) throws -> String {
        let envelope = StandardsMessageEnvelope(
            attachments: payload.attachments,
            text: payload.text,
            version: 1
        )
        let data = try JSONEncoder().encode(envelope)
        return String(decoding: data, as: UTF8.self)
    }

    private func decodeStandardsPayload(_ plaintext: String) -> (text: String, attachments: [SecureAttachmentReference]) {
        guard
            let data = plaintext.data(using: .utf8),
            let envelope = try? JSONDecoder().decode(StandardsMessageEnvelope.self, from: data),
            envelope.version == 1
        else {
            return (plaintext, [])
        }
        return (envelope.text, envelope.attachments)
    }

    private func isMlsFanoutCompatibleThread(_ thread: RelayThread) -> Bool {
        if let bootstrap = thread.mlsBootstrap {
            if bootstrap.ciphersuite.caseInsensitiveCompare(Self.mlsFanoutCiphersuite) == .orderedSame {
                return true
            }
            if bootstrap.groupId.lowercased().hasPrefix(Self.mlsFanoutGroupPrefix.lowercased()) {
                return true
            }
        }
        return thread.messages.contains { message in
            guard let wireMessage = message.wireMessage else {
                return false
            }
            return (try? decodeMlsFanoutEnvelope(wireMessage)) != nil
        }
    }

    private func decodeMlsFanoutEnvelope(_ wireMessage: String) throws -> StandardsMlsFanoutEnvelope? {
        guard let data = wireMessage.data(using: .utf8) else {
            return nil
        }
        guard let envelope = try? JSONDecoder().decode(StandardsMlsFanoutEnvelope.self, from: data) else {
            return nil
        }
        guard envelope.format == Self.mlsFanoutEnvelopeFormat, envelope.version == 1 else {
            return nil
        }
        guard !envelope.senderId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw RelayClientError.requestFailed("Compatible group envelope is missing its sender id.")
        }
        guard !envelope.recipients.isEmpty else {
            throw RelayClientError.requestFailed("Compatible group envelope has no recipients.")
        }
        if envelope.recipients.contains(where: {
            $0.toUserId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
            $0.messageKind.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
            $0.wireMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }) {
            throw RelayClientError.requestFailed("Compatible group envelope contains an invalid recipient entry.")
        }
        return envelope
    }

    private func routingState(for thread: ConversationThread) throws -> (mailboxHandle: String, deliveryCapability: String) {
        guard
            let mailboxHandle = thread.rawThread.mailboxHandle,
            let deliveryCapability = thread.rawThread.deliveryCapability,
            !mailboxHandle.isEmpty,
            !deliveryCapability.isEmpty
        else {
            throw RelayClientError.requestFailed("This conversation is missing its current relay routing capability on this Mac. Sync once, then try again.")
        }
        return (mailboxHandle, deliveryCapability)
    }

    private func callRemoteParticipant(in thread: ConversationThread, currentUserId: String) -> RelayUser? {
        let remoteParticipants = thread.participants.filter { $0.id != currentUserId }
        return remoteParticipants.count == 1 ? remoteParticipants[0] : nil
    }

    private func callPreflightRejection(
        thread: ConversationThread,
        currentUserId: String,
        remote: RelayUser
    ) -> String? {
        let callsHealth = relayHealthStatus?.calls
        let trust = contactSecurityState.contacts[remote.id]
        if !callsEnabled {
            return "Enable voice calls in Account Center before starting a call."
        }
        if callsHealth?.signalingEnabled != true {
            return "The selected relay does not advertise call signaling."
        }
        if callsHealth?.voiceEnabled != true {
            return "The selected relay does not advertise voice calls."
        }
        if thread.rawThread.participantIds.count != 2 {
            return "Voice calls are currently limited to one-to-one conversations."
        }
        if thread.rawThread.mailboxHandle?.isEmpty != false || thread.rawThread.deliveryCapability?.isEmpty != false {
            return "This conversation is missing its call signaling route. Sync and try again."
        }
        if trust?.blockedAt != nil {
            return "\(remote.displayName) is blocked on this Mac. Unblock them before calling."
        }
        if trust?.status == .changed {
            return "\(remote.displayName)'s security number changed. Verify the contact before calling."
        }
        if callsContactsOnly && trust == nil {
            return "Calls are limited to contacts known on this Mac."
        }
        if callsVerifiedOnly && trust?.status != .verified {
            return "\(remote.displayName) must be verified before calls are allowed."
        }
        if currentUserId == remote.id {
            return "You cannot start a call with your own profile."
        }
        return nil
    }

    private func ensureMicrophonePermissionForCall(
        thread: ConversationThread,
        identity: LocalIdentity,
        remote: RelayUser? = nil,
        direction: CallDirection = .incoming
    ) async -> Bool {
        switch AVCaptureDevice.authorizationStatus(for: .audio) {
        case .authorized:
            microphonePermissionStatus = "granted"
            return true
        case .notDetermined:
            microphonePermissionStatus = "requesting"
            if activeCall == nil, let remote {
                let now = ISO8601DateFormatter().string(from: Date())
                activeCall = ActiveCallState(
                    callId: UUID().uuidString.lowercased(),
                    threadId: thread.id,
                    remoteUserId: remote.id,
                    remoteName: remote.displayName.isEmpty ? remote.username : remote.displayName,
                    direction: direction,
                    phase: .requestingPermission,
                    startedAt: now,
                    updatedAt: now,
                    mediaStatus: Self.callSignalingOnlyMediaStatus,
                    routingStatus: "Microphone permission is required before starting a voice call."
                )
            }
            let granted = await withCheckedContinuation { continuation in
                AVCaptureDevice.requestAccess(for: .audio) { granted in
                    continuation.resume(returning: granted)
                }
            }
            refreshMicrophonePermissionStatus()
            if !granted {
                markMicrophonePermissionDenied(thread: thread, remote: remote, direction: direction)
            }
            return granted
        case .denied, .restricted:
            microphonePermissionStatus = "denied"
            markMicrophonePermissionDenied(thread: thread, remote: remote, direction: direction)
            return false
        @unknown default:
            microphonePermissionStatus = "unknown"
            markMicrophonePermissionDenied(thread: thread, remote: remote, direction: direction)
            return false
        }
    }

    private func markMicrophonePermissionDenied(
        thread: ConversationThread,
        remote: RelayUser?,
        direction: CallDirection
    ) {
        let now = ISO8601DateFormatter().string(from: Date())
        callTimeoutTask?.cancel()
        stopCallCue()
        callMediaEngine.stopLocalAudio()
        if let call = activeCall {
            activeCall = call.copy(
                phase: .permissionDenied,
                updatedAt: now,
                routingStatus: "Microphone permission required."
            )
        } else if let remote {
            activeCall = ActiveCallState(
                callId: UUID().uuidString.lowercased(),
                threadId: thread.id,
                remoteUserId: remote.id,
                remoteName: remote.displayName.isEmpty ? remote.username : remote.displayName,
                direction: direction,
                phase: .permissionDenied,
                startedAt: now,
                updatedAt: now,
                mediaStatus: Self.callSignalingOnlyMediaStatus,
                routingStatus: "Microphone permission required."
            )
        }
        errorMessage = "Microphone access is disabled. Enable it in System Settings > Privacy & Security > Microphone to place or answer voice calls."
    }

    private func scheduleCallTimeout(callId: String) {
        callTimeoutTask?.cancel()
        callTimeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 45_000_000_000)
            guard !Task.isCancelled else { return }
            await MainActor.run {
                guard let self, let call = self.activeCall, call.callId == callId else {
                    return
                }
                switch call.phase {
                case .incoming, .calling, .ringing, .requestingPermission:
                    self.rememberLocallyClosedCall(call.callId)
                    let timedOutCall = call.copy(
                        phase: .timedOut,
                        updatedAt: ISO8601DateFormatter().string(from: Date()),
                        routingStatus: "Call timed out."
                    )
                    self.activeCall = timedOutCall
                    self.stopCallCue()
                    self.callMediaEngine.stopLocalAudio()
                    self.statusMessage = "Call timed out."
                    if call.direction == .incoming && !self.macAppActive {
                        Task { await self.postMacCallNotification(call: timedOutCall, missed: true) }
                    }
                    if let identity = self.currentIdentity,
                       let thread = (self.threads + self.archivedThreads).first(where: { $0.id == call.threadId }) {
                        Task {
                            _ = try? await self.postCallSignal(
                                thread: thread,
                                identity: identity,
                                callId: call.callId,
                                kind: call.direction == .incoming ? "call-missed" : "call-timeout",
                                action: call.direction == .incoming ? "voice-missed" : "voice-timeout"
                            )
                        }
                    }
                case .permissionDenied, .signalingReady, .ended, .failed, .timedOut:
                    break
                }
            }
        }
    }

    private func staleIncomingCallReason(call: ActiveCallState, thread: ConversationThread, identityId: String) -> String? {
        guard call.direction == .incoming else {
            return nil
        }
        let latestSignal = (thread.rawThread.callSignals ?? [])
            .filter { $0.callId == call.callId }
            .max { lhs, rhs in callSignalIsAfter(rhs, lhs) }
        if let latestSignal,
           latestSignal.senderId != identityId,
           terminalCallSignalKinds.contains(latestSignal.kind) {
            return "closed"
        }
        if let startedAt = parseCallDate(call.startedAt),
           Date().timeIntervalSince(startedAt) > 45 {
            return "expired"
        }
        return nil
    }

    private func playCallCueIfEnabled(incoming: Bool) {
        guard callRingtoneEnabled else { return }
        stopCallCue()
        callCueTask = Task { [weak self] in
            while !Task.isCancelled {
                await MainActor.run {
                    guard self?.callRingtoneEnabled == true else {
                        return
                    }
                    let names = incoming ? ["Hero", "Glass", "Ping"] : ["Funk", "Hero", "Glass"]
                    if let sound = names.compactMap({ NSSound(named: NSSound.Name($0)) }).first {
                        sound.volume = incoming ? 0.72 : 0.52
                        sound.play()
                    } else {
                        NSSound.beep()
                    }
                }
                try? await Task.sleep(nanoseconds: incoming ? 1_900_000_000 : 3_800_000_000)
            }
        }
    }

    private func stopCallCue() {
        callCueTask?.cancel()
        callCueTask = nil
    }

    private func endOrRejectActiveCall(kind: String, action: String, finalPhase: CallPhase) async {
        guard let call = activeCall else { return }
        rememberLocallyClosedCall(call.callId)
        callTimeoutTask?.cancel()
        stopCallCue()
        callMediaEngine.stopLocalAudio()
        activeCall = nil
        statusMessage = "Closing encrypted call signaling..."
        errorMessage = nil
        guard let identity = currentIdentity,
              let thread = (threads + archivedThreads).first(where: { $0.id == call.threadId })
        else {
            return
        }
        do {
            _ = try await postCallSignal(
                thread: thread,
                identity: identity,
                callId: call.callId,
                kind: kind,
                action: action
            )
            statusMessage = "Call signaling closed."
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func postCallSignal(
        thread: ConversationThread,
        identity: LocalIdentity,
        callId: String,
        kind: String,
        action: String,
        mediaDescriptionOverride: NotrusCallMediaDescription? = nil
    ) async throws -> String {
        let route = try routingState(for: thread)
        let iceConfig: RelayIceServerConfig?
        if kind == "call-offer" || kind == "call-answer" {
            iceConfig = try await currentRelayClient.callIceServers(forceTurn: privacyModeEnabled && callsForceTurnInPrivacyMode)
        } else {
            iceConfig = nil
        }
        let signal = try signedCallSignal(
            threadId: thread.id,
            senderId: identity.id,
            signingRepresentation: identity.signingRepresentation,
            callId: callId,
            kind: kind,
            encryptedPayload: try await callSignalPayload(
                action: action,
                kind: kind,
                callId: callId,
                thread: thread,
                localUserId: identity.id,
                iceConfig: iceConfig,
                mediaDescriptionOverride: mediaDescriptionOverride
            )
        )
        do {
            let response = try await currentRelayClient.postCallSignal(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                signal: signal
            )
            guard response.ok else {
                throw RelayClientError.requestFailed("The relay rejected the call signal.")
            }
            if kind.isRingRtcTransportKind {
                callMediaEngine.markCurrentSignalSent()
            }
            if mediaDescriptionOverride == nil && (kind == "call-offer" || kind == "call-answer") {
                try await postPendingRingRtcSignals(thread: thread, identity: identity, callId: callId)
            }
            return callRoutingStatus(iceConfig)
        } catch {
            if kind.isRingRtcTransportKind {
                callMediaEngine.markCurrentSignalFailed()
            }
            throw error
        }
    }

    private func postPendingRingRtcSignals(
        thread: ConversationThread,
        identity: LocalIdentity,
        callId: String
    ) async throws {
        let pendingSignals = await callMediaEngine.drainPendingIceCandidates()
        try await postRingRtcDescriptions(
            pendingSignals,
            thread: thread,
            identity: identity,
            callId: callId
        )
    }

    private func postRingRtcDescriptions(
        _ descriptions: [NotrusCallMediaDescription],
        thread: ConversationThread,
        identity: LocalIdentity,
        callId: String
    ) async throws {
        for description in descriptions {
            let signalKind: String
            switch description.type {
            case "opaque":
                signalKind = "call-opaque"
            case "candidate", "ice-candidate":
                signalKind = "call-ice-candidate"
            case "hangup", "busy":
                continue
            default:
                continue
            }
            _ = try await postCallSignal(
                thread: thread,
                identity: identity,
                callId: callId,
                kind: signalKind,
                action: signalKind == "call-opaque" ? "voice-opaque" : "voice-ice-candidate",
                mediaDescriptionOverride: description
            )
        }
    }

    private func signedCallSignal(
        threadId: String,
        senderId: String,
        signingRepresentation: String,
        callId: String,
        kind: String,
        encryptedPayload: String
    ) throws -> RelayCallSignal {
        let unsigned = RelayCallSignal(
            callId: callId,
            createdAt: ISO8601DateFormatter().string(from: Date()),
            encryptedPayload: encryptedPayload,
            eventId: UUID().uuidString.lowercased(),
            kind: kind,
            senderId: senderId,
            signature: "",
            threadId: threadId
        )
        let signingKey = try NotrusCrypto.loadSigningPrivateKey(signingRepresentation)
        let signature = try NotrusCrypto.signText(signingKey, text: callSignalSignaturePayload(unsigned))
        return RelayCallSignal(
            callId: unsigned.callId,
            createdAt: unsigned.createdAt,
            encryptedPayload: unsigned.encryptedPayload,
            eventId: unsigned.eventId,
            kind: unsigned.kind,
            senderId: unsigned.senderId,
            signature: signature,
            threadId: unsigned.threadId
        )
    }

    private func callSignalSignaturePayload(_ signal: RelayCallSignal) -> String {
        "{\"callId\":\(jsonQuoted(signal.callId)),\"createdAt\":\(jsonQuoted(signal.createdAt)),\"encryptedPayload\":\(jsonQuoted(signal.encryptedPayload)),\"eventId\":\(jsonQuoted(signal.eventId)),\"kind\":\(jsonQuoted(signal.kind)),\"senderId\":\(jsonQuoted(signal.senderId)),\"threadId\":\(jsonQuoted(signal.threadId))}"
    }

    private func jsonQuoted(_ value: String) -> String {
        let data = try? JSONEncoder().encode(value)
        return data.flatMap { String(data: $0, encoding: .utf8) } ?? "\"\""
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

    private func callSignalPayload(
        action: String,
        kind: String,
        callId: String,
        thread: ConversationThread,
        localUserId: String,
        iceConfig: RelayIceServerConfig?,
        mediaDescriptionOverride: NotrusCallMediaDescription? = nil
    ) async throws -> String {
        let routingMode = iceConfig?.routingMode ?? "standard"
        let forceTurnOnly = routingMode.lowercased() == "turn-only"
        let serverTypes = Array(Set((iceConfig?.iceServers ?? []).flatMap(\.urls).map { url in
            let lowered = url.lowercased()
            if lowered.hasPrefix("turn:") || lowered.hasPrefix("turns:") {
                return "turn"
            }
            if lowered.hasPrefix("stun:") || lowered.hasPrefix("stuns:") {
                return "stun"
            }
            return "custom"
        })).sorted()
        let mediaDescription: [String: Any]
        let mediaEngine: String
        if let mediaDescriptionOverride {
            mediaDescription = mediaDescriptionOverride.jsonObject(forceTurnOnly: forceTurnOnly)
            mediaEngine = mediaDescriptionOverride.isRingRtc ? "signal-ringrtc-call-manager" : callMediaEngine.mediaEngineName
        } else {
            mediaEngine = callMediaEngine.mediaEngineName
            switch kind {
        case "call-offer":
            guard let remote = callRemoteParticipant(in: thread, currentUserId: localUserId) else {
                throw RelayClientError.requestFailed("Voice calls are currently limited to one-to-one conversations.")
            }
            mediaDescription = try await callMediaEngine
                .createOffer(
                    callId: callId,
                    iceConfig: iceConfig,
                    localUserId: localUserId,
                    remoteUserId: remote.id
                )
                .jsonObject(forceTurnOnly: forceTurnOnly)
        case "call-answer":
            guard let remote = callRemoteParticipant(in: thread, currentUserId: localUserId) else {
                throw RelayClientError.requestFailed("Voice calls are currently limited to one-to-one conversations.")
            }
            guard let remoteOfferSignal = (thread.rawThread.callSignals ?? [])
                .filter({ $0.callId == callId && $0.kind == "call-offer" })
                .max(by: { lhs, rhs in callSignalIsAfter(rhs, lhs) }),
                  let remoteOffer = decodeCallMediaDescription(remoteOfferSignal)
            else {
                throw RelayClientError.requestFailed("The incoming call offer is missing its WebRTC media description.")
            }
            if !remoteOffer.isRingRtc {
                _ = try remoteOffer.requiringDtlsFingerprint(role: "incoming offer")
            }
            mediaDescription = try await callMediaEngine
                .createAnswer(
                    callId: callId,
                    iceConfig: iceConfig,
                    remoteOffer: remoteOffer,
                    localUserId: localUserId,
                    remoteUserId: remote.id
                )
                .jsonObject(forceTurnOnly: forceTurnOnly)
        default:
            mediaDescription = staticCallMediaDescriptionJson(
                kind: kind,
                routingMode: routingMode,
                forceTurnOnly: forceTurnOnly
            )
            }
        }
        let payload: [String: Any] = [
            "action": action,
            "kind": kind,
            "media": "voice",
            "mediaEngine": mediaEngine,
            "mediaDescription": mediaDescription,
            "routingMode": routingMode,
            "serverTypes": serverTypes,
            "version": 1,
        ]
        let data = try JSONSerialization.data(withJSONObject: payload, options: [])
        return data.base64EncodedString()
    }

    private func decodeCallMediaDescription(_ signal: RelayCallSignal) -> NotrusCallMediaDescription? {
        guard let payloadData = Data(base64Encoded: signal.encryptedPayload),
              let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
              let media = payload["mediaDescription"] as? [String: Any]
        else {
            return nil
        }
        let ringRtcPayload = media["ringRtcPayload"] as? String
        let ringRtcCallId = Self.stringValue(media["ringRtcCallId"])
        let ringRtcCandidates = (media["ringRtcIceCandidates"] as? [String] ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let hasRingRtc = ringRtcPayload != nil || ringRtcCallId != nil || !ringRtcCandidates.isEmpty
        let type = media["type"] as? String ?? "offer"
        let rawSdp = media["sdp"] as? String ?? ""
        let sdp = rawSdp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (hasRingRtc ? NotrusCallMediaDescription.ringRtcPlaceholderSdp(type: type) : "")
            : rawSdp
        guard !sdp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        let candidates = (media["iceCandidates"] as? [[String: Any]] ?? []).compactMap { item -> NotrusCallIceCandidate? in
            guard let candidateSdp = item["sdp"] as? String,
                  !candidateSdp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            else {
                return nil
            }
            return NotrusCallIceCandidate(
                sdpMid: item["sdpMid"] as? String,
                sdpMLineIndex: (item["sdpMLineIndex"] as? NSNumber)?.int32Value ?? 0,
                sdp: candidateSdp
            )
        }
        return NotrusCallMediaDescription(
            type: type,
            sdp: sdp,
            iceCandidates: candidates,
            iceCandidatePolicy: media["iceCandidatePolicy"] as? String ?? "all-candidates",
            ringRtcCallId: ringRtcCallId,
            ringRtcPayload: ringRtcPayload,
            ringRtcIceCandidates: ringRtcCandidates,
            ringRtcRemoteDeviceId: (media["ringRtcRemoteDeviceId"] as? NSNumber)?.intValue ?? 1
        )
    }

    private func staticCallMediaDescriptionJson(
        kind: String,
        routingMode: String,
        forceTurnOnly: Bool
    ) -> [String: Any] {
        [
            "type": kind == "call-accepted" || kind == "call-answer" ? "answer" : "offer",
            "sdp": callMediaDescriptionSdp(kind: kind, routingMode: routingMode, forceTurnOnly: forceTurnOnly),
            "iceCandidates": [[String: String]](),
            "iceCandidatePolicy": forceTurnOnly ? "relay-only" : "all-candidates",
            "dtlsSrtp": true,
            "identityBinding": "notrus-signed-call-signal-v1",
        ]
    }

    private func callMediaDescriptionSdp(kind: String, routingMode: String, forceTurnOnly: Bool) -> String {
        let sdpRole = kind == "call-accepted" || kind == "call-answer" ? "answer" : "offer"
        let icePolicy = forceTurnOnly ? "turn-only" : routingMode
        return [
            "v=0",
            "o=notrus 0 0 IN IP4 0.0.0.0",
            "s=Notrus encrypted voice \(sdpRole)",
            "t=0 0",
            "a=group:BUNDLE audio",
            "a=msid-semantic: WMS notrus-voice",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111",
            "c=IN IP4 0.0.0.0",
            "a=mid:audio",
            "a=sendrecv",
            "a=rtcp-mux",
            "a=setup:actpass",
            "a=ice-options:trickle",
            "a=notrus-routing:\(icePolicy)",
            "a=notrus-identity-binding:notrus-signed-call-signal-v1",
            "a=rtpmap:111 opus/48000/2",
        ].joined(separator: "\r\n") + "\r\n"
    }

    private func callRoutingStatus(_ iceConfig: RelayIceServerConfig?) -> String {
        guard let iceConfig else {
            return "Call state synchronized."
        }
        let stun = iceConfig.stunConfigured == true ? "STUN" : "no STUN"
        let turn = iceConfig.turnConfigured == true ? "TURN" : "no TURN"
        return "Routing: \(iceConfig.routingMode ?? "standard") (\(stun) / \(turn))."
    }

    private var terminalCallSignalKinds: Set<String> {
        ["call-rejected", "call-busy", "call-timeout", "call-missed", "call-ended", "call-error"]
    }

    private var terminalCallPhases: Set<CallPhase> {
        [.permissionDenied, .ended, .failed, .timedOut]
    }

    private func parseCallDate(_ value: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: value) {
            return date
        }
        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        return standard.date(from: value)
    }

    private func callSignalDate(_ signal: RelayCallSignal) -> Date {
        parseCallDate(signal.createdAt) ?? .distantPast
    }

    private func callSignalKindPriority(_ kind: String) -> Int {
        if kind == "call-error" {
            return 90
        }
        if terminalCallSignalKinds.contains(kind) {
            return 85
        }
        switch kind {
        case "call-ice-candidate": return 75
        case "call-answer": return 80
        case "call-accepted": return 70
        case "call-ringing": return 60
        case "call-offer": return 50
        default: return 0
        }
    }

    private func callSignalIsAfter(_ lhs: RelayCallSignal, _ rhs: RelayCallSignal) -> Bool {
        let lhsDate = callSignalDate(lhs)
        let rhsDate = callSignalDate(rhs)
        if lhsDate != rhsDate {
            return lhsDate > rhsDate
        }
        let lhsPriority = callSignalKindPriority(lhs.kind)
        let rhsPriority = callSignalKindPriority(rhs.kind)
        if lhsPriority != rhsPriority {
            return lhsPriority > rhsPriority
        }
        return lhs.eventId > rhs.eventId
    }

    private func latestCallSignal(_ signals: [RelayCallSignal]) -> RelayCallSignal? {
        signals.max { lhs, rhs in
            callSignalIsAfter(rhs, lhs)
        }
    }

    private func latestCallStateSignal(_ signals: [RelayCallSignal]) -> RelayCallSignal? {
        signals
            .filter { $0.kind != "call-ice-candidate" && $0.kind != "call-opaque" }
            .max { lhs, rhs in
                callSignalIsAfter(rhs, lhs)
            }
    }

    private func rememberLocallyClosedCall(_ callId: String) {
        let normalized = callId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return }
        locallyClosedCallIds.insert(normalized)
        if locallyClosedCallIds.count > 80 {
            locallyClosedCallIds = Set(Array(locallyClosedCallIds).suffix(80))
        }
        UserDefaults.standard.set(Array(locallyClosedCallIds), forKey: locallyClosedCallIdsKey)
    }

    private func forgetLocallyClosedCall(_ callId: String) {
        let normalized = callId.trimmingCharacters(in: .whitespacesAndNewlines)
        if locallyClosedCallIds.remove(normalized) != nil {
            UserDefaults.standard.set(Array(locallyClosedCallIds), forKey: locallyClosedCallIdsKey)
        }
    }

    private func reconcileCallSignals(threads: [ConversationThread], identityId: String) {
        let terminalKinds = terminalCallSignalKinds
        if let currentCall = activeCall {
            let latestRemoteSignal = threads
                .flatMap { $0.rawThread.callSignals ?? [] }
                .filter { $0.callId == currentCall.callId && $0.senderId != identityId }
                .filter { $0.kind != "call-ice-candidate" && $0.kind != "call-opaque" }
                .max { lhs, rhs in callSignalIsAfter(rhs, lhs) }
            let updatedCall: ActiveCallState
            switch latestRemoteSignal?.kind {
            case "call-answer":
                stopCallCue()
                callTimeoutTask?.cancel()
                let connectedAt = latestRemoteSignal?.createdAt ?? ISO8601DateFormatter().string(from: Date())
                updatedCall = currentCall.copy(
                    phase: .signalingReady,
                    updatedAt: connectedAt,
                    connectedAt: currentCall.connectedAt ?? connectedAt,
                    mediaStatus: callMediaEngine.mediaEngineName == "signal-ringrtc-call-manager" ?
                        "Signal RingRTC media answer applied." :
                        "WebRTC audio answer applied.",
                    routingStatus: "Peer accepted encrypted call signaling."
                )
            case "call-accepted":
                stopCallCue()
                callTimeoutTask?.cancel()
                let connectedAt = latestRemoteSignal?.createdAt ?? ISO8601DateFormatter().string(from: Date())
                updatedCall = currentCall.copy(
                    phase: .signalingReady,
                    updatedAt: connectedAt,
                    connectedAt: currentCall.connectedAt ?? connectedAt,
                    routingStatus: "Peer accepted encrypted call signaling; waiting for media answer."
                )
            case "call-ringing":
                updatedCall = currentCall.copy(
                    phase: .ringing,
                    updatedAt: latestRemoteSignal?.createdAt,
                    routingStatus: "Peer is ringing."
                )
            case "call-rejected", "call-busy", "call-timeout", "call-missed", "call-ended":
                stopCallCue()
                callTimeoutTask?.cancel()
                callMediaEngine.stopLocalAudio()
                updatedCall = currentCall.copy(
                    phase: .ended,
                    updatedAt: latestRemoteSignal?.createdAt,
                    routingStatus: "Peer closed the call."
                )
            case "call-error":
                stopCallCue()
                callTimeoutTask?.cancel()
                callMediaEngine.stopLocalAudio()
                updatedCall = currentCall.copy(
                    phase: .failed,
                    updatedAt: latestRemoteSignal?.createdAt,
                    routingStatus: "Peer reported a call signaling error."
                )
            default:
                updatedCall = currentCall
            }
            if updatedCall != currentCall {
                let remoteTerminal = latestRemoteSignal.map { terminalKinds.contains($0.kind) } ?? false
                if remoteTerminal || updatedCall.phase == .ended || updatedCall.phase == .failed {
                    rememberLocallyClosedCall(updatedCall.callId)
                }
                if remoteTerminal || updatedCall.phase == .ended || updatedCall.phase == .failed {
                    activeCall = nil
                    statusMessage = updatedCall.phase == .failed ? "Call failed." : "Call ended."
                } else {
                    activeCall = updatedCall
                }
            }
            if resolveCompetingIncomingOffer(currentCall: currentCall, threads: threads, identityId: identityId) {
                return
            }
            processActiveCallTransportSignals(currentCall: currentCall, threads: threads, identityId: identityId)
            return
        }

        guard callsEnabled else {
            return
        }

        var latestByCallId: [String: (thread: ConversationThread, signal: RelayCallSignal)] = [:]
        for thread in threads {
            for signal in thread.rawThread.callSignals ?? [] {
                let existing = latestByCallId[signal.callId]
                if signal.kind != "call-ice-candidate" && signal.kind != "call-opaque" &&
                    (existing == nil || callSignalIsAfter(signal, existing!.signal)) {
                    latestByCallId[signal.callId] = (thread, signal)
                }
            }
        }
        let latestIncoming = latestByCallId.values
            .filter { candidate in
                candidate.signal.senderId != identityId &&
                    !locallyClosedCallIds.contains(candidate.signal.callId) &&
                    candidate.signal.kind == "call-offer"
            }
            .filter { candidate in
                guard let createdAt = parseCallDate(candidate.signal.createdAt) else {
                    return true
                }
                return Date().timeIntervalSince(createdAt) <= 45
            }
            .max { lhs, rhs in callSignalIsAfter(rhs.signal, lhs.signal) }

        guard let latestIncoming else {
            return
        }
        let thread = latestIncoming.thread
        let signal = latestIncoming.signal
        guard
            let remote = thread.participants.first(where: { $0.id == signal.senderId }),
            callPreflightRejection(thread: thread, currentUserId: identityId, remote: remote) == nil
        else {
            return
        }

        activeCall = ActiveCallState(
            callId: signal.callId,
            threadId: thread.id,
            remoteUserId: remote.id,
            remoteName: remote.displayName.isEmpty ? remote.username : remote.displayName,
            direction: .incoming,
            phase: .incoming,
            startedAt: signal.createdAt,
            updatedAt: signal.createdAt,
            mediaStatus: Self.callSignalingOnlyMediaStatus,
            routingStatus: "Incoming encrypted call offer."
        )
        scheduleCallTimeout(callId: signal.callId)
        if !isThreadMuted(thread.id) {
            playCallCueIfEnabled(incoming: true)
            if !macAppActive, let call = activeCall {
                Task { await postMacCallNotification(call: call) }
            }
        }
        statusMessage = "Incoming encrypted voice call from \(remote.displayName.isEmpty ? remote.username : remote.displayName)."
        errorMessage = nil
    }

    private func resolveCompetingIncomingOffer(
        currentCall: ActiveCallState,
        threads: [ConversationThread],
        identityId: String
    ) -> Bool {
        guard !terminalCallPhases.contains(currentCall.phase) else {
            return false
        }
        var latestByCallId: [String: (thread: ConversationThread, signal: RelayCallSignal)] = [:]
        for thread in threads where thread.id == currentCall.threadId {
            for signal in thread.rawThread.callSignals ?? [] {
                guard signal.senderId != identityId,
                      signal.callId != currentCall.callId,
                      !locallyClosedCallIds.contains(signal.callId)
                else {
                    continue
                }
                if signal.kind == "call-ice-candidate" || signal.kind == "call-opaque" {
                    continue
                }
                if let existing = latestByCallId[signal.callId] {
                    if callSignalIsAfter(signal, existing.signal) {
                        latestByCallId[signal.callId] = (thread, signal)
                    }
                } else {
                    latestByCallId[signal.callId] = (thread, signal)
                }
            }
        }
        let latestCompetingOffer = latestByCallId.values
            .filter { $0.signal.kind == "call-offer" }
            .filter { candidate in
                Date().timeIntervalSince(callSignalDate(candidate.signal)) <= 45
            }
            .max { lhs, rhs in callSignalIsAfter(rhs.signal, lhs.signal) }

        guard let latestCompetingOffer else {
            return false
        }
        let thread = latestCompetingOffer.thread
        let signal = latestCompetingOffer.signal
        guard currentCall.direction == .outgoing,
              currentCall.phase == .calling || currentCall.phase == .ringing
        else {
            rememberLocallyClosedCall(signal.callId)
            postTerminalCallSignalIfPossible(
                thread: thread,
                callId: signal.callId,
                kind: "call-busy",
                action: "voice-busy"
            )
            return false
        }
        if currentCall.callId <= signal.callId {
            rememberLocallyClosedCall(signal.callId)
            postTerminalCallSignalIfPossible(
                thread: thread,
                callId: signal.callId,
                kind: "call-busy",
                action: "voice-busy"
            )
            return false
        }

        guard let remote = thread.participants.first(where: { $0.id == signal.senderId }) else {
            return false
        }
        rememberLocallyClosedCall(currentCall.callId)
        postTerminalCallSignalIfPossible(
            thread: thread,
            callId: currentCall.callId,
            kind: "call-ended",
            action: "voice-ended"
        )
        callTimeoutTask?.cancel()
        stopCallCue()
        callMediaEngine.stopLocalAudio()
        activeCall = ActiveCallState(
            callId: signal.callId,
            threadId: thread.id,
            remoteUserId: remote.id,
            remoteName: remote.displayName.isEmpty ? remote.username : remote.displayName,
            direction: .incoming,
            phase: .incoming,
            startedAt: signal.createdAt,
            updatedAt: signal.createdAt,
            mediaStatus: Self.callSignalingOnlyMediaStatus,
            routingStatus: "Incoming encrypted call offer. Simultaneous outgoing call was closed."
        )
        scheduleCallTimeout(callId: signal.callId)
        if !isThreadMuted(thread.id) {
            playCallCueIfEnabled(incoming: true)
            if !macAppActive, let call = activeCall {
                Task { await postMacCallNotification(call: call) }
            }
        }
        statusMessage = "Incoming encrypted voice call from \(remote.displayName.isEmpty ? remote.username : remote.displayName)."
        errorMessage = nil
        return true
    }

    private func processActiveCallTransportSignals(
        currentCall: ActiveCallState,
        threads: [ConversationThread],
        identityId: String
    ) {
        guard let identity = currentIdentity,
              let thread = threads.first(where: { $0.id == currentCall.threadId })
        else {
            return
        }
        let transportSignals = (thread.rawThread.callSignals ?? [])
            .filter { $0.callId == currentCall.callId && $0.senderId != identityId }
            .filter { $0.kind == "call-answer" || $0.kind == "call-ice-candidate" || $0.kind == "call-opaque" }
            .sorted { callSignalIsAfter($1, $0) }
        for signal in transportSignals {
            guard processedCallTransportEventIds.insert(signal.eventId).inserted,
                  let mediaDescription = decodeCallMediaDescription(signal)
            else {
                continue
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    let pending = try await self.callMediaEngine.applyRemoteDescription(
                        mediaDescription,
                        localUserId: identity.id,
                        remoteUserId: signal.senderId
                    )
                    try await self.postRingRtcDescriptions(
                        pending,
                        thread: thread,
                        identity: identity,
                        callId: currentCall.callId
                    )
                } catch {
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    private func postTerminalCallSignalIfPossible(
        thread: ConversationThread,
        callId: String,
        kind: String,
        action: String
    ) {
        guard let identity = currentIdentity else { return }
        Task {
            _ = try? await postCallSignal(
                thread: thread,
                identity: identity,
                callId: callId,
                kind: kind,
                action: action
            )
        }
    }

    private func sendStaticMessage(thread: ConversationThread, identity: LocalIdentity, text: String) async throws {
        let roomKey = try roomKeyForThread(thread.rawThread, identity: identity)
        let outbound = try NotrusCrypto.sealMessage(
            text: text,
            roomKey: roomKey,
            senderId: identity.id,
            senderSigningRepresentation: identity.signingRepresentation,
            threadId: thread.id
        )
        let route = try routingState(for: thread)
        _ = try await currentRelayClient.postMessage(
            mailboxHandle: route.mailboxHandle,
            deliveryCapability: route.deliveryCapability,
            message: outbound.relayTransportForm()
        )
        statusMessage = "Sent signed ciphertext from the native macOS client."
    }

    private func sendStandardsSignalMessage(
        thread: ConversationThread,
        identity: LocalIdentity,
        payload: MessagePayload,
        deliveryRoute: (mailboxHandle: String, deliveryCapability: String)? = nil
    ) async throws {
        guard let signalState = identity.standardsSignalState else {
            throw RelayClientError.requestFailed("This macOS profile is missing its Signal standards state.")
        }

        let usersById = users.reduce(into: [String: RelayUser]()) { partial, user in
            partial[user.id] = user
        }
        guard var record = threadRecords[thread.id] else {
            throw RelayClientError.requestFailed("This direct thread is missing local Signal session metadata on this Mac.")
        }

        let remoteUserId =
            record.standardsSignalPeerUserId ??
            thread.participants.first(where: { $0.id != identity.id })?.id
        guard let remoteUserId else {
            throw RelayClientError.requestFailed("This direct thread is missing its remote participant.")
        }

        record.standardsSignalPeerUserId = remoteUserId
        guard let remoteUser = usersById[remoteUserId], let remoteBundle = remoteUser.signalBundle else {
            throw RelayClientError.requestFailed("The remote participant is not currently advertising a Signal pre-key bundle on the relay.")
        }

        let plaintext = try encodeStandardsPayload(payload)

        let encrypted = try await NativeExecution.run {
            try StandardsCoreBridge.signalEncrypt(
                localSignalState: signalState,
                localUserId: identity.id,
                plaintext: plaintext,
                remoteBundle: remoteBundle,
                remoteUserId: remoteUserId
            )
        }

        let updatedIdentity = identity.updatingStandards(signalState: encrypted.localSignalState)
        let outbound = OutboundMessage(
            createdAt: NotrusCrypto.isoNow(),
            id: UUID().uuidString.lowercased(),
            messageKind: encrypted.messageKind,
            protocolField: "signal-pqxdh-double-ratchet-v1",
            senderId: identity.id,
            threadId: thread.id,
            wireMessage: encrypted.wireMessage
        )

        record.messageCache[outbound.id] = CachedMessageState(
            attachments: payload.attachments,
            body: payload.text,
            hidden: payload.cover == true,
            status: "ok"
        )
        threadRecords[thread.id] = record
        try persistThreadStore()
        try persistCurrentIdentity(updatedIdentity)

        do {
            let route: (mailboxHandle: String, deliveryCapability: String)
            if let deliveryRoute {
                route = deliveryRoute
            } else {
                route = try routingState(for: thread)
            }
            _ = try await currentRelayClient.postMessage(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                message: outbound.relayTransportForm()
            )
            statusMessage = "Sent ciphertext over PQXDH + Double Ratchet."
        } catch {
            record.messageCache.removeValue(forKey: outbound.id)
            threadRecords[thread.id] = record
            try persistThreadStore()
            throw error
        }
    }

    private func sendStandardsMlsMessage(
        thread: ConversationThread,
        identity: LocalIdentity,
        payload: MessagePayload,
        deliveryRoute: (mailboxHandle: String, deliveryCapability: String)? = nil
    ) async throws {
        guard var record = threadRecords[thread.id] else {
            throw RelayClientError.requestFailed("This MLS thread is missing local thread state on this Mac.")
        }
        let plaintext = try encodeStandardsPayload(payload)
        let useFanoutCompatibility = isMlsFanoutCompatibleThread(thread.rawThread)
        let updatedIdentity: LocalIdentity
        let outboundWireMessage: String

        if useFanoutCompatibility {
            guard var signalState = identity.standardsSignalState else {
                throw RelayClientError.requestFailed("This macOS profile is missing the local Signal standards state required for group fanout.")
            }
            let recipients = try thread.participants
                .filter { $0.id != identity.id }
                .sorted { $0.id < $1.id }
                .map { recipient -> StandardsMlsFanoutRecipient in
                    guard let bundle = recipient.signalBundle else {
                        throw RelayClientError.requestFailed("\(recipient.displayName) is missing a Signal bundle required for group fanout.")
                    }
                    let encrypted = try StandardsCoreBridge.signalEncrypt(
                        localSignalState: signalState,
                        localUserId: identity.id,
                        plaintext: plaintext,
                        remoteBundle: bundle,
                        remoteUserId: recipient.id
                    )
                    signalState = encrypted.localSignalState
                    return StandardsMlsFanoutRecipient(
                        messageKind: encrypted.messageKind,
                        toUserId: recipient.id,
                        wireMessage: encrypted.wireMessage
                    )
                }
            let envelope = StandardsMlsFanoutEnvelope(
                format: Self.mlsFanoutEnvelopeFormat,
                senderId: identity.id,
                version: 1,
                recipients: recipients
            )
            let encodedEnvelope = try JSONEncoder().encode(envelope)
            guard let wireMessage = String(data: encodedEnvelope, encoding: .utf8) else {
                throw RelayClientError.requestFailed("Unable to encode the compatibility group envelope.")
            }
            outboundWireMessage = wireMessage
            updatedIdentity = identity.updatingStandards(signalState: signalState)
        } else {
            guard let mlsState = identity.standardsMlsState else {
                throw RelayClientError.requestFailed("This macOS profile is missing its MLS account state.")
            }
            guard let threadState = record.standardsMlsThreadState else {
                throw RelayClientError.requestFailed("This MLS thread is missing its local native group state on this Mac.")
            }
            let encrypted = try await NativeExecution.run {
                try StandardsCoreBridge.mlsEncryptMessage(
                    localMlsState: mlsState,
                    plaintext: plaintext,
                    threadState: threadState
                )
            }
            updatedIdentity = identity.updatingStandards(mlsState: encrypted.localMlsState)
            record.standardsMlsThreadState = encrypted.threadState
            outboundWireMessage = encrypted.wireMessage
        }

        let outbound = OutboundMessage(
            createdAt: NotrusCrypto.isoNow(),
            id: UUID().uuidString.lowercased(),
            messageKind: "mls-application",
            protocolField: "mls-rfc9420-v1",
            senderId: identity.id,
            threadId: thread.id,
            wireMessage: outboundWireMessage
        )

        record.messageCache[outbound.id] = CachedMessageState(
            attachments: payload.attachments,
            body: payload.text,
            hidden: payload.cover == true,
            status: "ok"
        )
        threadRecords[thread.id] = record
        try persistThreadStore()
        try persistCurrentIdentity(updatedIdentity)

        do {
            let route: (mailboxHandle: String, deliveryCapability: String)
            if let deliveryRoute {
                route = deliveryRoute
            } else {
                route = try routingState(for: thread)
            }
            _ = try await currentRelayClient.postMessage(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                message: outbound.relayTransportForm()
            )
            statusMessage = useFanoutCompatibility
                ? "Sent ciphertext over compatible group fanout transport."
                : "Sent ciphertext over RFC 9420 MLS."
        } catch {
            record.messageCache.removeValue(forKey: outbound.id)
            threadRecords[thread.id] = record
            try persistThreadStore()
            throw error
        }
    }

    private func editStandardsSignalMessage(
        thread: ConversationThread,
        identity: LocalIdentity,
        targetMessageId: String,
        payload: MessagePayload
    ) async throws {
        guard let signalState = identity.standardsSignalState else {
            throw RelayClientError.requestFailed("This macOS profile is missing its Signal standards state.")
        }
        guard var record = threadRecords[thread.id] else {
            throw RelayClientError.requestFailed("This direct thread is missing local Signal session metadata on this Mac.")
        }
        let remoteUserId =
            record.standardsSignalPeerUserId ??
            thread.participants.first(where: { $0.id != identity.id })?.id
        guard let remoteUserId else {
            throw RelayClientError.requestFailed("This direct thread is missing its remote participant.")
        }
        guard let remoteUser = users.first(where: { $0.id == remoteUserId }), let remoteBundle = remoteUser.signalBundle else {
            throw RelayClientError.requestFailed("The remote participant is not currently advertising a Signal pre-key bundle on the relay.")
        }

        let plaintext = try encodeStandardsPayload(payload)
        let encrypted = try await NativeExecution.run {
            try StandardsCoreBridge.signalEncrypt(
                localSignalState: signalState,
                localUserId: identity.id,
                plaintext: plaintext,
                remoteBundle: remoteBundle,
                remoteUserId: remoteUserId
            )
        }
        let updatedIdentity = identity.updatingStandards(signalState: encrypted.localSignalState)
        let outbound = OutboundMessage(
            createdAt: NotrusCrypto.isoNow(),
            id: UUID().uuidString.lowercased(),
            messageKind: encrypted.messageKind,
            protocolField: "signal-pqxdh-double-ratchet-v1",
            senderId: identity.id,
            threadId: thread.id,
            wireMessage: encrypted.wireMessage
        )

        let editedAt = NotrusCrypto.isoNow()
        record.messageCache[targetMessageId] = CachedMessageState(
            attachments: payload.attachments,
            body: payload.text,
            editedAt: editedAt,
            hidden: record.messageCache[targetMessageId]?.hidden ?? false,
            status: "ok"
        )
        record.messageCache[outbound.id] = CachedMessageState(body: "", hidden: true, status: "ok")
        threadRecords[thread.id] = record
        try persistThreadStore()
        try persistCurrentIdentity(updatedIdentity)

        do {
            let route = try routingState(for: thread)
            _ = try await currentRelayClient.postMessageEdit(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                targetMessageId: targetMessageId,
                message: outbound.relayTransportForm()
            )
            statusMessage = "Edited message."
        } catch {
            record.messageCache.removeValue(forKey: outbound.id)
            threadRecords[thread.id] = record
            try persistThreadStore()
            throw error
        }
    }

    private func editStandardsMlsMessage(
        thread: ConversationThread,
        identity: LocalIdentity,
        targetMessageId: String,
        payload: MessagePayload
    ) async throws {
        guard var record = threadRecords[thread.id] else {
            throw RelayClientError.requestFailed("This MLS thread is missing local thread state on this Mac.")
        }
        guard isMlsFanoutCompatibleThread(thread.rawThread) else {
            throw RelayClientError.requestFailed("Native MLS message edits are not enabled in this macOS build yet.")
        }
        guard var signalState = identity.standardsSignalState else {
            throw RelayClientError.requestFailed("This macOS profile is missing the local Signal standards state required for group fanout.")
        }

        let plaintext = try encodeStandardsPayload(payload)
        let recipients = try thread.participants
            .filter { $0.id != identity.id }
            .sorted { $0.id < $1.id }
            .map { recipient -> StandardsMlsFanoutRecipient in
                guard let bundle = recipient.signalBundle else {
                    throw RelayClientError.requestFailed("\(recipient.displayName) is missing a Signal bundle required for group fanout.")
                }
                let encrypted = try StandardsCoreBridge.signalEncrypt(
                    localSignalState: signalState,
                    localUserId: identity.id,
                    plaintext: plaintext,
                    remoteBundle: bundle,
                    remoteUserId: recipient.id
                )
                signalState = encrypted.localSignalState
                return StandardsMlsFanoutRecipient(
                    messageKind: encrypted.messageKind,
                    toUserId: recipient.id,
                    wireMessage: encrypted.wireMessage
                )
            }
        let envelope = StandardsMlsFanoutEnvelope(
            format: Self.mlsFanoutEnvelopeFormat,
            senderId: identity.id,
            version: 1,
            recipients: recipients
        )
        let encodedEnvelope = try JSONEncoder().encode(envelope)
        guard let wireMessage = String(data: encodedEnvelope, encoding: .utf8) else {
            throw RelayClientError.requestFailed("Unable to encode the compatibility group edit envelope.")
        }

        let updatedIdentity = identity.updatingStandards(signalState: signalState)
        let outbound = OutboundMessage(
            createdAt: NotrusCrypto.isoNow(),
            id: UUID().uuidString.lowercased(),
            messageKind: "mls-application",
            protocolField: "mls-rfc9420-v1",
            senderId: identity.id,
            threadId: thread.id,
            wireMessage: wireMessage
        )

        let editedAt = NotrusCrypto.isoNow()
        record.messageCache[targetMessageId] = CachedMessageState(
            attachments: payload.attachments,
            body: payload.text,
            editedAt: editedAt,
            hidden: record.messageCache[targetMessageId]?.hidden ?? false,
            status: "ok"
        )
        record.messageCache[outbound.id] = CachedMessageState(body: "", hidden: true, status: "ok")
        threadRecords[thread.id] = record
        try persistThreadStore()
        try persistCurrentIdentity(updatedIdentity)

        do {
            let route = try routingState(for: thread)
            _ = try await currentRelayClient.postMessageEdit(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                targetMessageId: targetMessageId,
                message: outbound.relayTransportForm()
            )
            statusMessage = "Edited group message."
        } catch {
            record.messageCache.removeValue(forKey: outbound.id)
            threadRecords[thread.id] = record
            try persistThreadStore()
            throw error
        }
    }

    private func sendPairwiseMessage(thread: ConversationThread, identity: LocalIdentity, payload: MessagePayload) async throws {
        guard var record = threadRecords[thread.id] else {
            throw NativeProtocolError.missingLocalBootstrap
        }
        guard let activeState = record.currentState ?? record.bootstrapState else {
            throw NativeProtocolError.missingLocalBootstrap
        }

        let previousState = activeState
        let sealed = try NotrusCrypto.sealPairwiseMessage(
            payload: payload,
            senderId: identity.id,
            senderSigningRepresentation: identity.signingRepresentation,
            threadId: thread.id,
            threadState: activeState
        )

        record.currentState = sealed.nextState
        record.messageCache[sealed.message.id] = CachedMessageState(body: payload.text, hidden: payload.cover == true, status: "ok")
        record.pendingSentStates[sealed.message.id] = sealed.nextState
        threadRecords[thread.id] = record
        try persistThreadStore()

        do {
            let route = try routingState(for: thread)
            _ = try await currentRelayClient.postMessage(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                message: sealed.message.relayTransportForm()
            )
            statusMessage = "Sent ciphertext over Experimental Pairwise Ratchet."
        } catch {
            record.currentState = previousState
            record.messageCache.removeValue(forKey: sealed.message.id)
            record.pendingSentStates.removeValue(forKey: sealed.message.id)
            threadRecords[thread.id] = record
            try persistThreadStore()
            throw error
        }
    }

    private func sendGroupTreeMessage(thread: ConversationThread, identity: LocalIdentity, payload: MessagePayload) async throws {
        guard var record = threadRecords[thread.id], let state = record.groupTreeState else {
            throw RelayClientError.requestFailed("This group thread is missing its local tree state on this Mac.")
        }

        let previousState = state
        let usersById = users.reduce(into: [String: RelayUser]()) { partial, user in
            partial[user.id] = user
        }
        let createdAt = NotrusCrypto.isoNow()
        var activeState = state
        var groupCommit: RelayGroupCommit? = nil

        if state.epochMessageCount >= groupEpochRotationInterval {
            let commit = try NotrusCrypto.createRotatedGroupCommit(
                createdAt: createdAt,
                committedBy: identity.id,
                participantIds: thread.participants.map(\.id),
                senderEncryptionRepresentation: identity.encryptionRepresentation,
                senderSigningRepresentation: identity.signingRepresentation,
                threadId: thread.id,
                threadState: state,
                usersById: usersById
            )
            activeState = commit.nextState
            groupCommit = commit.groupCommit
        }

        let sealed = try NotrusCrypto.sealGroupTreeMessage(
            payload: payload,
            senderId: identity.id,
            senderSigningRepresentation: identity.signingRepresentation,
            threadId: thread.id,
            threadState: activeState,
            groupCommit: groupCommit
        )

        record.groupTreeState = sealed.nextState
        record.messageCache[sealed.message.id] = CachedMessageState(body: payload.text, hidden: payload.cover == true, status: "ok")
        threadRecords[thread.id] = record
        try persistThreadStore()

        do {
            let route = try routingState(for: thread)
            _ = try await currentRelayClient.postMessage(
                mailboxHandle: route.mailboxHandle,
                deliveryCapability: route.deliveryCapability,
                message: sealed.message.relayTransportForm()
            )
            statusMessage = groupCommit == nil
                ? "Sent ciphertext over Experimental Group Tree v3."
                : "Sent ciphertext over Experimental Group Tree v3 and rotated the epoch."
        } catch {
            record.groupTreeState = previousState
            record.messageCache.removeValue(forKey: sealed.message.id)
            threadRecords[thread.id] = record
            try persistThreadStore()
            throw error
        }
    }

    private func sortConversationThreads(_ left: ConversationThread, _ right: ConversationThread) -> Bool {
        let leftDate = left.rawThread.messages.last?.createdAt ?? left.rawThread.createdAt
        let rightDate = right.rawThread.messages.last?.createdAt ?? right.rawThread.createdAt
        return leftDate > rightDate
    }

    private func resetSignalPeerForFreshDirectChat(identity: LocalIdentity, remoteUserId: String) async throws -> LocalIdentity {
        guard let signalState = identity.standardsSignalState else {
            return identity
        }
        let reset = try await NativeExecution.run {
            try StandardsCoreBridge.signalResetPeer(localSignalState: signalState, remoteUserId: remoteUserId)
        }
        let refreshed = try await NativeExecution.run {
            try StandardsCoreBridge.refreshSignalBundle(signalState: reset.localSignalState)
        }
        let refreshedIdentity = identity.updatingStandards(
            signalBundle: refreshed.signalBundle,
            signalState: refreshed.signalState
        )
        try persistCurrentIdentity(refreshedIdentity)
        let registration = try await bootstrapRelaySession(identity: refreshedIdentity)
        let registeredIdentity = mergeRegisteredIdentity(refreshedIdentity, registered: registration.user)
        if registeredIdentity != refreshedIdentity {
            try persistCurrentIdentity(registeredIdentity)
        }
        return registeredIdentity
    }

    private func restoreDeletedContactsIfPresent(_ userIds: [String]) throws {
        var changed = false
        for userId in userIds {
            guard var record = contactSecurityState.contacts[userId], record.deletedAt != nil else {
                continue
            }
            record.deletedAt = nil
            contactSecurityState.contacts[userId] = record
            changed = true
        }

        if changed {
            try persistSecurityState()
        }
    }

    private func hasUsableContactHandle(_ user: RelayUser) -> Bool {
        guard let contactHandle = user.contactHandle, !contactHandle.isEmpty else {
            return false
        }
        guard let expiresAt = user.contactHandleExpiresAt, !expiresAt.isEmpty else {
            return true
        }
        guard let expiry = ISO8601DateFormatter().date(from: expiresAt) else {
            return true
        }
        return expiry.timeIntervalSinceNow > 15
    }

    private func refreshedRoutingUsers(
        selectedUserIds: [String],
        participantsById: [String: RelayUser]
    ) async throws -> [String: RelayUser] {
        var resolved = participantsById
        var refreshedUsers: [RelayUser] = []

        for userId in selectedUserIds {
            guard let user = resolved[userId] else {
                continue
            }
            if hasUsableContactHandle(user) {
                continue
            }

            let response = try await currentRelayClient.searchDirectory(query: user.username.lowercased())
            guard let refreshed = response.results.first(where: { $0.id == user.id && hasUsableContactHandle($0) }) else {
                throw RelayClientError.requestFailed("\(user.displayName) is missing a current opaque routing handle. Search the username again and try once more.")
            }
            resolved[userId] = refreshed
            refreshedUsers.append(refreshed)
        }

        if !refreshedUsers.isEmpty {
            users = mergeDirectoryMatches(users, refreshedUsers)
            directorySearchResults = mergeDirectoryMatches(directorySearchResults, refreshedUsers)
        }

        return resolved
    }

    private func mergeDirectoryMatches(_ lists: [RelayUser]...) -> [RelayUser] {
        lists
            .flatMap { $0 }
            .reduce(into: [String: RelayUser]()) { partial, user in
                partial[user.id] = user
            }
            .values
            .sorted { $0.username.localizedCaseInsensitiveCompare($1.username) == .orderedAscending }
    }

    private func matchesDirectoryQuery(_ user: RelayUser, query: String) -> Bool {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return true
        }
        let normalized = trimmed.lowercased()
        let compact = directorySearchCompact(trimmed)
        let username = user.username.lowercased()
        let displayName = user.displayName.lowercased()
        let compactUsername = directorySearchCompact(user.username)
        let compactDisplayName = directorySearchCompact(user.displayName)
        let normalizedCode = normalizeDirectoryCode(trimmed)

        return username.contains(normalized) ||
            displayName.contains(normalized) ||
            (normalizedCode != nil && (user.directoryCode == normalizedCode || user.directoryCode?.hasPrefix(normalizedCode!) == true)) ||
            (!compact.isEmpty && (compactUsername.contains(compact) || compactDisplayName.contains(compact)))
    }

    private func directorySearchCompact(_ value: String) -> String {
        String(value.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) })
    }

    private func normalizeDirectoryCode(_ value: String) -> String? {
        let normalized = String(value.uppercased().unicodeScalars.filter { CharacterSet(charactersIn: "ABCDEF0123456789").contains($0) })
        return normalized.count >= 4 ? normalized : nil
    }

    private func persistSecurityState() throws {
        guard let identity = currentIdentity else {
            return
        }
        try securityStateStore.saveState(contactSecurityState, for: identity)
    }

    func reconcileContactSecurityState(users directory: [RelayUser], identity: LocalIdentity) -> ContactSecurityState {
        var state = contactSecurityState
        let now = NotrusCrypto.isoNow()

        for user in directory where user.id != identity.id {
            if var existing = state.contacts[user.id] {
                existing.username = user.username
                existing.displayName = user.displayName
                existing.lastSeenAt = now

                if existing.observedFingerprint != user.fingerprint {
                    let previousObserved = existing.observedFingerprint
                    existing.observedFingerprint = user.fingerprint
                    existing.observedPrekeyFingerprint = user.prekeyFingerprint
                    existing.lastKeyChangeAt = now
                    if existing.trustedFingerprint != user.fingerprint {
                        existing.status = .changed
                        state.events = appendSecurityEvent(
                            to: state.events,
                            ContactSecurityEvent(
                                id: "identity-change:\(user.id):\(user.fingerprint)",
                                userId: user.id,
                                username: user.username,
                                displayName: user.displayName,
                                createdAt: now,
                                kind: "identity-key-changed",
                                message: "\(user.displayName)'s identity key changed on the relay. Do not trust the new key until you verify the safety number out of band.",
                                severity: "warning",
                                requiresAction: true,
                                dismissedAt: nil,
                                observedFingerprint: user.fingerprint,
                                trustedFingerprint: previousObserved
                            )
                        )
                    }
                } else if
                    existing.observedPrekeyFingerprint != user.prekeyFingerprint,
                    existing.trustedFingerprint == user.fingerprint
                {
                    existing.observedPrekeyFingerprint = user.prekeyFingerprint
                    existing.trustedPrekeyFingerprint = user.prekeyFingerprint
                    existing.lastPrekeyRotationAt = now
                    state.events = appendSecurityEvent(
                        to: state.events,
                        ContactSecurityEvent(
                            id: "prekey-rotation:\(user.id):\(user.prekeyFingerprint ?? "none")",
                            userId: user.id,
                            username: user.username,
                            displayName: user.displayName,
                            createdAt: now,
                            kind: "prekey-rotated",
                            message: "\(user.displayName) rotated their published prekey material. This is expected and does not replace identity verification.",
                            severity: "info",
                            requiresAction: false,
                            dismissedAt: nil,
                            observedFingerprint: user.fingerprint,
                            trustedFingerprint: existing.trustedFingerprint
                        )
                    )
                }

                state.contacts[user.id] = existing
            } else {
                state.contacts[user.id] = ContactTrustRecord(
                    userId: user.id,
                    username: user.username,
                    displayName: user.displayName,
                    observedFingerprint: user.fingerprint,
                    trustedFingerprint: user.fingerprint,
                    observedPrekeyFingerprint: user.prekeyFingerprint,
                    trustedPrekeyFingerprint: user.prekeyFingerprint,
                    firstSeenAt: now,
                    lastSeenAt: now,
                    lastVerifiedAt: nil,
                    verificationMethod: nil,
                    lastKeyChangeAt: nil,
                    lastPrekeyRotationAt: nil,
                    status: .unverified
                )
                state.events = appendSecurityEvent(
                    to: state.events,
                    ContactSecurityEvent(
                        id: "first-seen:\(user.id):\(user.fingerprint)",
                        userId: user.id,
                        username: user.username,
                        displayName: user.displayName,
                        createdAt: now,
                        kind: "first-seen",
                        message: "\(user.displayName) is new to this Mac. The first contact state is unverified until you compare the safety number out of band.",
                        severity: "info",
                        requiresAction: true,
                        dismissedAt: nil,
                        observedFingerprint: user.fingerprint,
                        trustedFingerprint: user.fingerprint
                    )
                )
            }
        }

        state.events.sort { $0.createdAt > $1.createdAt }
        return state
    }

    private func appendSecurityEvent(
        to events: [ContactSecurityEvent],
        _ candidate: ContactSecurityEvent
    ) -> [ContactSecurityEvent] {
        guard events.contains(where: { $0.id == candidate.id }) == false else {
            return events
        }
        return [candidate] + events
    }

    private func contactSecurityWarnings(for participants: [RelayUser], identityId: String) -> [String] {
        let remoteParticipants = participants.filter { $0.id != identityId }
        if remoteParticipants.contains(where: { contactSecurityState.contacts[$0.id]?.status == .changed }) {
            return ["A contact in this conversation presented a different identity key than the one previously trusted on this Mac. Verify the safety number before sending anything sensitive."]
        }

        if remoteParticipants.contains(where: { contactSecurityState.contacts[$0.id]?.status == .unverified }) {
            return ["A contact in this conversation is still unverified on this Mac. Compare the safety number out of band before relying on the conversation for high-risk content."]
        }

        return []
    }

    private func shouldDisplayMessage(
        _ message: RelayMessage,
        cached: CachedMessageState?,
        record: ThreadStoreRecord?
    ) -> Bool {
        record?.shouldDisplayAfterLocalHistoryDelete(
            createdAt: message.createdAt,
            editOf: message.editOf,
            cached: cached
        ) ?? (message.editOf == nil && cached?.hidden != true)
    }

    private func shouldListThread(_ thread: ConversationThread) -> Bool {
        threadRecords[thread.id]?.shouldListAfterLocalHistoryDelete(
            visibleMessageCount: thread.messages.count,
            isSelected: selectedThreadID == thread.id
        ) ?? true
    }

    private func hiddenMaterializedThread(
        thread: RelayThread,
        usersById: [String: RelayUser],
        identityId: String,
        record: ThreadStoreRecord
    ) -> ConversationThread {
        let participants = thread.participantIds.compactMap { usersById[$0] }
        return ConversationThread(
            id: thread.id,
            title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identityId),
            protocolLabel: NotrusProtocolCatalog.spec(for: thread.protocolField ?? "static-room-v1").label,
            participants: participants,
            rawThread: thread,
            messages: [],
            warning: "This local conversation was deleted on this Mac.",
            supported: false
        )
    }

    private func materialize(
        thread: RelayThread,
        usersById: [String: RelayUser],
        identity: inout LocalIdentity
    ) throws -> ConversationThread {
        let participants = thread.participantIds.compactMap { usersById[$0] }
        let title = resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id)
        let protocolName = thread.protocolField ?? "static-room-v1"
        var warnings = contactSecurityWarnings(for: participants, identityId: identity.id)

        switch protocolName {
        case "signal-pqxdh-double-ratchet-v1" where participants.count == 2:
            return try materializeStandardsSignalThread(
                thread: thread,
                usersById: usersById,
                participants: participants,
                identity: &identity,
                warnings: warnings
            )
        case "mls-rfc9420-v1" where participants.count >= 3:
            return try materializeStandardsMlsThread(
                thread: thread,
                usersById: usersById,
                participants: participants,
                identity: &identity,
                warnings: warnings
            )
        case "pairwise-v2" where participants.count == 2:
            let roomKey = resolveLegacyRoomKey(thread: thread, usersById: usersById, identity: identity, warnings: &warnings)
            return try materializePairwiseThread(
                thread: thread,
                usersById: usersById,
                participants: participants,
                identity: identity,
                roomKey: roomKey,
                warnings: warnings
            )
        case "group-tree-v3" where participants.count >= 3:
            let roomKey = resolveLegacyRoomKey(thread: thread, usersById: usersById, identity: identity, warnings: &warnings)
            return try materializeGroupTreeThread(
                thread: thread,
                usersById: usersById,
                participants: participants,
                identity: identity,
                roomKey: roomKey,
                warnings: warnings
            )
        case "group-epoch-v2":
            return materializeUnsupportedThread(
                thread: thread,
                participants: participants,
                usersById: usersById,
                title: title,
                protocolName: protocolName,
                reason: "Group Epoch v2 is still metadata-only in the native client.",
                warnings: warnings
            )
        case "static-room-v1":
            let roomKey = resolveLegacyRoomKey(thread: thread, usersById: usersById, identity: identity, warnings: &warnings)
            return try materializeStaticThread(
                thread: thread,
                usersById: usersById,
                participants: participants,
                title: title,
                roomKey: roomKey,
                warnings: warnings
            )
        default:
            return materializeUnsupportedThread(
                thread: thread,
                participants: participants,
                usersById: usersById,
                title: title,
                protocolName: protocolName,
                reason: "This thread advertises a protocol the native client does not recognize.",
                warnings: warnings
            )
        }
    }

    private func resolveLegacyRoomKey(
        thread: RelayThread,
        usersById: [String: RelayUser],
        identity: LocalIdentity,
        warnings: inout [String]
    ) -> Data? {
        guard let envelope = thread.envelopes.first(where: { $0.toUserId == identity.id }) else {
            warnings.append("This Mac is missing a room-key envelope for the thread.")
            return nil
        }

        guard let sender = usersById[envelope.fromUserId] else {
            warnings.append("The room-key sender is missing from the relay directory.")
            return nil
        }

        do {
            return try NotrusCrypto.unwrapRoomKeyEnvelope(
                envelope: envelope,
                recipientEncryptionRepresentation: identity.encryptionRepresentation,
                senderEncryptionPublicJwk: sender.encryptionPublicJwk,
                senderSigningPublicJwk: sender.signingPublicJwk
            )
        } catch {
            warnings.append(error.localizedDescription)
            return nil
        }
    }

    private func canSkipLocalDecrypt(_ cached: CachedMessageState?) -> Bool {
        guard let cached else { return false }
        if cached.hidden { return true }
        if cached.status == "ok", !cached.body.isEmpty || !cached.attachments.isEmpty { return true }
        if cached.status == "missing-local-state", !cached.body.isEmpty { return true }
        return false
    }

    private func displayBody(cached: CachedMessageState?, fallback: String) -> String {
        if let body = cached?.body.trimmingCharacters(in: .whitespacesAndNewlines), !body.isEmpty {
            return body
        }
        guard let attachments = cached?.attachments, !attachments.isEmpty else {
            return fallback
        }
        if attachments.count == 1 {
            let name = attachments[0].fileName.trimmingCharacters(in: .whitespacesAndNewlines)
            return name.isEmpty ? "Attachment" : name
        }
        return "\(attachments.count) attachments"
    }

    private func materializeStandardsSignalThread(
        thread: RelayThread,
        usersById: [String: RelayUser],
        participants: [RelayUser],
        identity: inout LocalIdentity,
        warnings: [String]
    ) throws -> ConversationThread {
        var threadWarnings = warnings
        guard let remoteUser = participants.first(where: { $0.id != identity.id }) else {
            return materializeUnsupportedThread(
                thread: thread,
                participants: participants,
                usersById: usersById,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolName: "signal-pqxdh-double-ratchet-v1",
                reason: "The Signal direct thread is missing its remote participant.",
                warnings: threadWarnings
            )
        }

        guard var signalState = identity.standardsSignalState else {
            return materializeUnsupportedThread(
                thread: thread,
                participants: participants,
                usersById: usersById,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolName: "signal-pqxdh-double-ratchet-v1",
                reason: "This macOS profile does not have its local Signal standards state.",
                warnings: threadWarnings
            )
        }

        var record = threadRecords[thread.id] ?? ThreadStoreRecord(
            protocolField: "signal-pqxdh-double-ratchet-v1",
            standardsSignalPeerUserId: remoteUser.id
        )
        record.standardsSignalPeerUserId = remoteUser.id

        if
            record.processedMessageCount > thread.messages.count ||
            (
                record.processedMessageCount > 0 &&
                thread.messages[record.processedMessageCount - 1].id != record.lastProcessedMessageId
            )
        {
            record.processedMessageCount = 0
            record.lastProcessedMessageId = nil
            threadWarnings.append("This Mac detected changed relay transcript ordering and preserved readable local messages while rechecking newer ciphertext.")
        }

        for message in thread.messages {
            if !record.shouldProcessAfterLocalHistoryDelete(createdAt: message.createdAt) {
                continue
            }
            if message.deletedForEveryoneAt != nil {
                record.messageCache[message.id] = CachedMessageState(
                    attachments: [],
                    body: "Message deleted",
                    hidden: record.messageCache[message.id]?.hidden ?? false,
                    status: "deleted-everyone"
                )
                continue
            }

            if let editOf = message.editOf {
                if record.messageCache[message.id]?.hidden == true {
                    continue
                }
                if message.senderId == identity.id {
                    record.messageCache[message.id] = CachedMessageState(body: "", hidden: true, status: "ok")
                    continue
                }
                guard let sender = usersById[message.senderId] else {
                    record.messageCache[message.id] = CachedMessageState(
                        body: "Sender record missing from directory.",
                        hidden: true,
                        status: "missing-sender"
                    )
                    continue
                }
                if let messageKind = message.messageKind, let wireMessage = message.wireMessage {
                    do {
                        let opened = try StandardsCoreBridge.signalDecrypt(
                            localSignalState: signalState,
                            localUserId: identity.id,
                            messageKind: messageKind,
                            remoteUserId: sender.id,
                            wireMessage: wireMessage
                        )
                        let decodedPayload = decodeStandardsPayload(opened.plaintext)
                        signalState = opened.localSignalState
                        identity = identity.updatingStandards(signalState: signalState)
                        record.messageCache[editOf] = CachedMessageState(
                            attachments: decodedPayload.attachments,
                            body: decodedPayload.text,
                            editedAt: message.createdAt,
                            hidden: record.messageCache[editOf]?.hidden ?? false,
                            status: "ok"
                        )
                        record.messageCache[message.id] = CachedMessageState(body: "", hidden: true, status: "ok")
                    } catch {
                        threadWarnings.append("A Notrus message edit from \(sender.displayName) failed decryption or authentication.")
                        record.messageCache[message.id] = CachedMessageState(
                            body: error.localizedDescription,
                            hidden: true,
                            status: "invalid"
                        )
                    }
                } else {
                    threadWarnings.append("A Notrus message edit was missing its authenticated wire payload.")
                    record.messageCache[message.id] = CachedMessageState(
                        body: "The Notrus edit event was incomplete.",
                        hidden: true,
                        status: "invalid"
                    )
                }
                continue
            }

            if canSkipLocalDecrypt(record.messageCache[message.id]) {
                continue
            }

            guard let sender = usersById[message.senderId] else {
                record.messageCache[message.id] = CachedMessageState(
                    body: "Sender record missing from directory.",
                    hidden: false,
                    status: "missing-sender"
                )
                continue
            }

            if message.senderId == identity.id {
                record.messageCache[message.id] = record.messageCache[message.id] ?? CachedMessageState(
                    body: "Local plaintext unavailable on this Mac for that previously-sent Notrus message.",
                    hidden: false,
                    status: "missing-local-state"
                )
            } else if let messageKind = message.messageKind, let wireMessage = message.wireMessage {
                do {
                    let opened = try StandardsCoreBridge.signalDecrypt(
                        localSignalState: signalState,
                        localUserId: identity.id,
                        messageKind: messageKind,
                        remoteUserId: sender.id,
                        wireMessage: wireMessage
                    )
                    let decodedPayload = decodeStandardsPayload(opened.plaintext)
                    signalState = opened.localSignalState
                    identity = identity.updatingStandards(signalState: signalState)
                    record.messageCache[message.id] = CachedMessageState(
                        attachments: decodedPayload.attachments,
                        body: decodedPayload.text,
                        hidden: false,
                        status: "ok"
                    )
                } catch {
                    threadWarnings.append("A Notrus message from \(sender.displayName) failed decryption or authentication.")
                    if !canSkipLocalDecrypt(record.messageCache[message.id]) {
                        record.messageCache[message.id] = CachedMessageState(
                            body: error.localizedDescription,
                            hidden: false,
                            status: "invalid"
                        )
                    }
                }
            } else {
                threadWarnings.append("A Notrus message was missing its authenticated wire payload.")
                record.messageCache[message.id] = CachedMessageState(
                    body: "The Notrus wire message was incomplete.",
                    hidden: false,
                    status: "invalid"
                )
            }

        }

        record.processedMessageCount = thread.messages.count
        record.lastProcessedMessageId = thread.messages.last?.id
        threadRecords[thread.id] = record

        let messages = thread.messages.compactMap { message -> DecryptedMessage? in
            if message.editOf != nil {
                return nil
            }
            let cached = record.messageCache[message.id]
            if !shouldDisplayMessage(message, cached: cached, record: record) {
                return nil
            }

            let deleted = message.deletedForEveryoneAt != nil
            return DecryptedMessage(
                attachments: deleted ? [] : cached?.attachments ?? [],
                id: message.id,
                senderId: message.senderId,
                senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                createdAt: message.createdAt,
                body: deleted ? "Message deleted" : displayBody(
                    cached: cached,
                    fallback: "Local plaintext unavailable for this Notrus message."
                ),
                editedAt: deleted ? nil : cached?.editedAt,
                status: deleted ? "deleted-everyone" : cached?.status ?? "missing-local-state"
            )
        }

        return ConversationThread(
            id: thread.id,
            title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
            protocolLabel: NotrusProtocolCatalog.spec(for: "signal-pqxdh-double-ratchet-v1").label,
            participants: participants,
            rawThread: thread,
            messages: messages,
            warning: threadWarnings.first,
            supported: true
        )
    }

    private func materializeStandardsMlsThread(
        thread: RelayThread,
        usersById: [String: RelayUser],
        participants: [RelayUser],
        identity: inout LocalIdentity,
        warnings: [String]
    ) throws -> ConversationThread {
        var threadWarnings = warnings
        if isMlsFanoutCompatibleThread(thread) {
            guard var signalState = identity.standardsSignalState else {
                return materializeUnsupportedThread(
                    thread: thread,
                    participants: participants,
                    usersById: usersById,
                    title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                    protocolName: "mls-rfc9420-v1",
                    reason: "This macOS profile is missing the local Signal standards state required for compatible group fanout.",
                    warnings: threadWarnings
                )
            }

            var record = threadRecords[thread.id] ?? ThreadStoreRecord(protocolField: "mls-rfc9420-v1")
            if
                record.processedMessageCount > thread.messages.count ||
                (
                    record.processedMessageCount > 0 &&
                    thread.messages[record.processedMessageCount - 1].id != record.lastProcessedMessageId
                )
            {
                record = ThreadStoreRecord(
                    hiddenAt: record.hiddenAt,
                    mutedAt: record.mutedAt,
                    purgedAt: record.purgedAt,
                    localTitle: record.localTitle,
                    messageCache: record.messageCache,
                    processedMessageCount: 0,
                    protocolField: "mls-rfc9420-v1"
                )
                threadWarnings.append("This Mac detected changed relay transcript ordering and preserved readable local group messages while rechecking newer ciphertext.")
            }

            for message in thread.messages {
                if !record.shouldProcessAfterLocalHistoryDelete(createdAt: message.createdAt) {
                    continue
                }
                if message.deletedForEveryoneAt != nil {
                    record.messageCache[message.id] = CachedMessageState(
                        attachments: [],
                        body: "Message deleted",
                        hidden: record.messageCache[message.id]?.hidden ?? false,
                        status: "deleted-everyone"
                    )
                    continue
                }

                if let editOf = message.editOf {
                    if record.messageCache[message.id]?.hidden == true {
                        continue
                    }
                    if message.senderId == identity.id {
                        record.messageCache[message.id] = CachedMessageState(body: "", hidden: true, status: "ok")
                        continue
                    }
                    if let wireMessage = message.wireMessage {
                        do {
                            guard let envelope = try decodeMlsFanoutEnvelope(wireMessage), envelope.senderId == message.senderId else {
                                throw RelayClientError.requestFailed("The compatible group edit envelope was malformed.")
                            }
                            guard let recipient = envelope.recipients.first(where: { $0.toUserId == identity.id }) else {
                                throw RelayClientError.requestFailed("This Mac did not receive a recipient envelope for that group edit.")
                            }
                            let opened = try StandardsCoreBridge.signalDecrypt(
                                localSignalState: signalState,
                                localUserId: identity.id,
                                messageKind: recipient.messageKind,
                                remoteUserId: message.senderId,
                                wireMessage: recipient.wireMessage
                            )
                            let decodedPayload = decodeStandardsPayload(opened.plaintext)
                            signalState = opened.localSignalState
                            identity = identity.updatingStandards(signalState: signalState)
                            record.messageCache[editOf] = CachedMessageState(
                                attachments: decodedPayload.attachments,
                                body: decodedPayload.text,
                                editedAt: message.createdAt,
                                hidden: record.messageCache[editOf]?.hidden ?? false,
                                status: "ok"
                            )
                            record.messageCache[message.id] = CachedMessageState(body: "", hidden: true, status: "ok")
                        } catch {
                            threadWarnings.append("A compatible group edit from \(usersById[message.senderId]?.displayName ?? "Unknown user") failed decryption.")
                            record.messageCache[message.id] = CachedMessageState(
                                body: error.localizedDescription,
                                hidden: true,
                                status: "invalid"
                            )
                        }
                    } else {
                        threadWarnings.append("A compatible group edit was missing its envelope payload.")
                        record.messageCache[message.id] = CachedMessageState(
                            body: "The compatible group edit envelope payload was incomplete.",
                            hidden: true,
                            status: "invalid"
                        )
                    }
                    continue
                }

                if canSkipLocalDecrypt(record.messageCache[message.id]) {
                    continue
                }

                if message.senderId == identity.id {
                    record.messageCache[message.id] = record.messageCache[message.id] ?? CachedMessageState(
                        body: "Local plaintext unavailable on this Mac for that previously-sent compatible group message.",
                        hidden: false,
                        status: "missing-local-state"
                    )
                } else if let wireMessage = message.wireMessage {
                    do {
                        guard let envelope = try decodeMlsFanoutEnvelope(wireMessage), envelope.senderId == message.senderId else {
                            throw RelayClientError.requestFailed("The compatible group envelope was malformed.")
                        }
                        guard let recipient = envelope.recipients.first(where: { $0.toUserId == identity.id }) else {
                            throw RelayClientError.requestFailed("This Mac did not receive a recipient envelope for that group message.")
                        }
                        let opened = try StandardsCoreBridge.signalDecrypt(
                            localSignalState: signalState,
                            localUserId: identity.id,
                            messageKind: recipient.messageKind,
                            remoteUserId: message.senderId,
                            wireMessage: recipient.wireMessage
                        )
                        let decodedPayload = decodeStandardsPayload(opened.plaintext)
                        signalState = opened.localSignalState
                        identity = identity.updatingStandards(signalState: signalState)
                        record.messageCache[message.id] = CachedMessageState(
                            attachments: decodedPayload.attachments,
                            body: decodedPayload.text,
                            hidden: false,
                            status: "ok"
                        )
                    } catch {
                        threadWarnings.append("A compatible group envelope from \(usersById[message.senderId]?.displayName ?? "Unknown user") failed decryption.")
                        record.messageCache[message.id] = CachedMessageState(
                            body: error.localizedDescription,
                            hidden: false,
                            status: "invalid"
                        )
                    }
                } else {
                    threadWarnings.append("A compatible group message was missing its envelope payload.")
                    record.messageCache[message.id] = CachedMessageState(
                        body: "The compatible group envelope payload was incomplete.",
                        hidden: false,
                        status: "invalid"
                    )
                }

            }

            record.processedMessageCount = thread.messages.count
            record.lastProcessedMessageId = thread.messages.last?.id
            threadRecords[thread.id] = record
            let messages = thread.messages.compactMap { message -> DecryptedMessage? in
                if message.editOf != nil {
                    return nil
                }
                let cached = record.messageCache[message.id]
                if !shouldDisplayMessage(message, cached: cached, record: record) {
                    return nil
                }
                let deleted = message.deletedForEveryoneAt != nil
                return DecryptedMessage(
                    attachments: deleted ? [] : cached?.attachments ?? [],
                    id: message.id,
                    senderId: message.senderId,
                    senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                    createdAt: message.createdAt,
                    body: deleted ? "Message deleted" : displayBody(
                        cached: cached,
                        fallback: "Local plaintext unavailable for this compatible group message."
                    ),
                    editedAt: deleted ? nil : cached?.editedAt,
                    status: deleted ? "deleted-everyone" : cached?.status ?? "missing-local-state"
                )
            }

            return ConversationThread(
                id: thread.id,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolLabel: NotrusProtocolCatalog.spec(for: "mls-rfc9420-v1").label,
                participants: participants,
                rawThread: thread,
                messages: messages,
                warning: threadWarnings.first,
                supported: true
            )
        }

        guard var mlsState = identity.standardsMlsState else {
            return materializeUnsupportedThread(
                thread: thread,
                participants: participants,
                usersById: usersById,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolName: "mls-rfc9420-v1",
                reason: "This macOS profile does not have its local MLS account state.",
                warnings: threadWarnings
            )
        }

        func joinFromWelcome() throws -> ThreadStoreRecord {
            guard let bootstrap = thread.mlsBootstrap else {
                throw RelayClientError.requestFailed("This MLS thread is missing its bootstrap welcome on the relay.")
            }

            let joined = try StandardsCoreBridge.mlsJoinGroup(
                localMlsState: mlsState,
                localUserId: identity.id,
                threadBootstrap: bootstrap
            )
            mlsState = joined.localMlsState
            identity = identity.updatingStandards(mlsState: mlsState)
            return ThreadStoreRecord(
                processedMessageCount: 0,
                protocolField: "mls-rfc9420-v1",
                standardsMlsThreadState: joined.threadState
            )
        }

        var record = threadRecords[thread.id] ?? {
            if thread.createdBy == identity.id {
                return ThreadStoreRecord(protocolField: "mls-rfc9420-v1")
            }

            do {
                return try joinFromWelcome()
            } catch {
                threadWarnings.append(error.localizedDescription)
                return ThreadStoreRecord(protocolField: "mls-rfc9420-v1")
            }
        }()

        if
            record.processedMessageCount > thread.messages.count ||
            (
                record.processedMessageCount > 0 &&
                thread.messages[record.processedMessageCount - 1].id != record.lastProcessedMessageId
            )
        {
            if thread.createdBy == identity.id {
                return materializeUnsupportedThread(
                    thread: thread,
                    participants: participants,
                    usersById: usersById,
                    title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                    protocolName: "mls-rfc9420-v1",
                    reason: "This Mac no longer has a valid creator-side MLS transcript for the group. Restore a newer recovery archive or recreate the group.",
                    warnings: threadWarnings
                )
            }

            record = try joinFromWelcome()
            threadWarnings.append("Local MLS state was rebuilt from the welcome because the transcript changed.")
        }

        if record.standardsMlsThreadState == nil {
            if thread.createdBy == identity.id {
                return materializeUnsupportedThread(
                    thread: thread,
                    participants: participants,
                    usersById: usersById,
                    title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                    protocolName: "mls-rfc9420-v1",
                    reason: "This Mac is missing the creator-side MLS group state. Restore a recovery archive or recreate the group.",
                    warnings: threadWarnings
                )
            }

            record = try joinFromWelcome()
        }

        for message in thread.messages.dropFirst(record.processedMessageCount) {
            if !record.shouldProcessAfterLocalHistoryDelete(createdAt: message.createdAt) {
                record.processedMessageCount += 1
                record.lastProcessedMessageId = message.id
                continue
            }
            guard let sender = usersById[message.senderId] else {
                record.messageCache[message.id] = CachedMessageState(
                    body: "Sender record missing from directory.",
                    hidden: false,
                    status: "missing-sender"
                )
                record.processedMessageCount += 1
                record.lastProcessedMessageId = message.id
                continue
            }

            if message.senderId == identity.id {
                record.messageCache[message.id] = record.messageCache[message.id] ?? CachedMessageState(
                    body: "Local plaintext unavailable on this Mac for that previously-sent MLS message.",
                    hidden: false,
                    status: "missing-local-state"
                )
            } else if let wireMessage = message.wireMessage, let threadState = record.standardsMlsThreadState {
                do {
                    let opened = try StandardsCoreBridge.mlsProcessMessage(
                        localMlsState: mlsState,
                        threadState: threadState,
                        wireMessage: wireMessage
                    )
                    let decodedPayload = decodeStandardsPayload(opened.plaintext)
                    mlsState = opened.localMlsState
                    identity = identity.updatingStandards(mlsState: mlsState)
                    record.standardsMlsThreadState = opened.threadState
                    record.messageCache[message.id] = CachedMessageState(
                        attachments: decodedPayload.attachments,
                        body: decodedPayload.text,
                        hidden: false,
                        status: "ok"
                    )
                } catch {
                    threadWarnings.append("An MLS message from \(sender.displayName) failed decryption or processing.")
                    record.messageCache[message.id] = CachedMessageState(
                        body: error.localizedDescription,
                        hidden: false,
                        status: "invalid"
                    )
                }
            } else {
                threadWarnings.append("An MLS message was missing its authenticated wire payload.")
                record.messageCache[message.id] = CachedMessageState(
                    body: "The MLS wire message was incomplete.",
                    hidden: false,
                    status: "invalid"
                )
            }

            record.processedMessageCount += 1
            record.lastProcessedMessageId = message.id
        }

        threadRecords[thread.id] = record

        let messages = thread.messages.compactMap { message -> DecryptedMessage? in
            let cached = record.messageCache[message.id]
            if !shouldDisplayMessage(message, cached: cached, record: record) {
                return nil
            }

            return DecryptedMessage(
                attachments: cached?.attachments ?? [],
                id: message.id,
                senderId: message.senderId,
                senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                createdAt: message.createdAt,
                body: displayBody(
                    cached: cached,
                    fallback: "Local plaintext unavailable for this MLS message."
                ),
                status: cached?.status ?? "missing-local-state"
            )
        }

        return ConversationThread(
            id: thread.id,
            title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
            protocolLabel: NotrusProtocolCatalog.spec(for: "mls-rfc9420-v1").label,
            participants: participants,
            rawThread: thread,
            messages: messages,
            warning: threadWarnings.first,
            supported: true
        )
    }

    private func materializeStaticThread(
        thread: RelayThread,
        usersById: [String: RelayUser],
        participants: [RelayUser],
        title: String,
        roomKey: Data?,
        warnings: [String]
    ) throws -> ConversationThread {
        var threadWarnings = warnings
        let historyRecord = threadRecords[thread.id]
        let messages = thread.messages.compactMap { message -> DecryptedMessage? in
            if !shouldDisplayMessage(message, cached: nil, record: historyRecord) {
                return nil
            }
            guard let sender = usersById[message.senderId] else {
                return DecryptedMessage(
                    id: message.id,
                    senderId: message.senderId,
                    senderName: "Unknown user",
                    createdAt: message.createdAt,
                    body: "Sender record missing from the directory.",
                    status: "missing-sender"
                )
            }

            guard let roomKey else {
                return DecryptedMessage(
                    id: message.id,
                    senderId: message.senderId,
                    senderName: sender.displayName,
                    createdAt: message.createdAt,
                    body: "Unable to decrypt because this Mac does not currently trust the room key.",
                    status: "missing-room-key"
                )
            }

            do {
                let body = try NotrusCrypto.openMessage(
                    message: message,
                    roomKey: roomKey,
                    senderSigningPublicJwk: sender.signingPublicJwk
                )
                return DecryptedMessage(
                    id: message.id,
                    senderId: message.senderId,
                    senderName: sender.displayName,
                    createdAt: message.createdAt,
                    body: body,
                    status: "ok"
                )
            } catch {
                threadWarnings.append("A message from \(sender.displayName) failed integrity verification.")
                return DecryptedMessage(
                    id: message.id,
                    senderId: message.senderId,
                    senderName: sender.displayName,
                    createdAt: message.createdAt,
                    body: error.localizedDescription,
                    status: "invalid"
                )
            }
        }

        return ConversationThread(
            id: thread.id,
            title: title,
            protocolLabel: NotrusCrypto.protocolLabel("static-room-v1"),
            participants: participants,
            rawThread: thread,
            messages: messages,
            warning: threadWarnings.first,
            supported: true
        )
    }

    private func materializePairwiseThread(
        thread: RelayThread,
        usersById: [String: RelayUser],
        participants: [RelayUser],
        identity: LocalIdentity,
        roomKey: Data?,
        warnings: [String]
    ) throws -> ConversationThread {
        var threadWarnings = warnings
        guard let remoteUser = participants.first(where: { $0.id != identity.id }) else {
            return materializeUnsupportedThread(
                thread: thread,
                participants: participants,
                usersById: usersById,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolName: "pairwise-v2",
                reason: "Pairwise thread is missing its remote participant record.",
                warnings: warnings
            )
        }

        if !(try NotrusCrypto.verifySignedPrekeyRecord(remoteUser)) {
            threadWarnings.append("\(remoteUser.displayName)'s signed prekey could not be verified from the relay directory.")
        }

        guard let roomKey else {
            let historyRecord = threadRecords[thread.id]
            let messages = thread.messages.compactMap { message -> DecryptedMessage? in
                if !shouldDisplayMessage(message, cached: nil, record: historyRecord) {
                    return nil
                }
                return DecryptedMessage(
                    id: message.id,
                    senderId: message.senderId,
                    senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                    createdAt: message.createdAt,
                    body: "Unable to initialize the pairwise ratchet because this Mac could not unlock the bootstrap room secret.",
                    status: "missing-room-key"
                )
            }
            return ConversationThread(
                id: thread.id,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolLabel: NotrusCrypto.protocolLabel("pairwise-v2"),
                participants: participants,
                rawThread: thread,
                messages: messages,
                warning: threadWarnings.first,
                supported: true
            )
        }

        var record = threadRecords[thread.id]
        if record == nil {
            if thread.createdBy == identity.id {
                threadWarnings.append("Local ratchet bootstrap state is missing for this direct thread on this Mac.")
                let historyRecord = threadRecords[thread.id]
                let messages = thread.messages.compactMap { message -> DecryptedMessage? in
                    if !shouldDisplayMessage(message, cached: nil, record: historyRecord) {
                        return nil
                    }
                    return DecryptedMessage(
                        id: message.id,
                        senderId: message.senderId,
                        senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                        createdAt: message.createdAt,
                        body: "Local ratchet bootstrap state is missing on this Mac. Recreate the conversation or restore a newer native state snapshot.",
                        status: "missing-local-state"
                    )
                }
                return ConversationThread(
                    id: thread.id,
                    title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                    protocolLabel: NotrusCrypto.protocolLabel("pairwise-v2"),
                    participants: participants,
                    rawThread: thread,
                    messages: messages,
                    warning: threadWarnings.first,
                    supported: true
                )
            }

            guard let initialRatchetPublicJwk = thread.initialRatchetPublicJwk else {
                throw RelayClientError.requestFailed("This pairwise thread is missing its initial ratchet bootstrap key.")
            }

            record = ThreadStoreRecord(
                bootstrapState: try NotrusCrypto.createPairwiseRecipientThreadState(
                    creatorId: thread.createdBy,
                    creatorRatchetPublicJwk: initialRatchetPublicJwk,
                    localUserId: identity.id,
                    recipientPrekeyRepresentation: identity.prekeyRepresentation,
                    roomKey: roomKey,
                    threadId: thread.id
                ),
                currentState: nil,
                groupTreeState: nil,
                lastProcessedMessageId: nil,
                messageCache: [:],
                pendingSentStates: [:],
                processedMessageCount: 0,
                protocolField: "pairwise-v2"
            )
        }

        guard var resolvedRecord = record else {
            throw NativeProtocolError.missingLocalBootstrap
        }
        resolvedRecord.currentState = resolvedRecord.currentState ?? resolvedRecord.bootstrapState

        if
            resolvedRecord.processedMessageCount > thread.messages.count ||
            (
                resolvedRecord.processedMessageCount > 0 &&
                thread.messages[resolvedRecord.processedMessageCount - 1].id != resolvedRecord.lastProcessedMessageId
            )
        {
            resolvedRecord.currentState = resolvedRecord.bootstrapState
            resolvedRecord.processedMessageCount = 0
            resolvedRecord.lastProcessedMessageId = nil
            threadWarnings.append("Local pairwise ratchet state was replayed from bootstrap because the transcript changed.")
        }

        for message in thread.messages.dropFirst(resolvedRecord.processedMessageCount) {
            guard let sender = usersById[message.senderId] else {
                resolvedRecord.messageCache[message.id] = CachedMessageState(
                    body: "Sender record missing from directory.",
                    hidden: false,
                    status: "missing-sender"
                )
                resolvedRecord.processedMessageCount += 1
                resolvedRecord.lastProcessedMessageId = message.id
                continue
            }

            if message.senderId == identity.id {
                if let pending = resolvedRecord.pendingSentStates.removeValue(forKey: message.id) {
                    resolvedRecord.currentState = pending
                }
                resolvedRecord.messageCache[message.id] = resolvedRecord.messageCache[message.id] ?? CachedMessageState(
                    body: "Local plaintext unavailable on this Mac for that previously-sent ratcheted message.",
                    hidden: false,
                    status: "missing-local-state"
                )
            } else if let activeState = resolvedRecord.currentState {
                do {
                    let opened = try NotrusCrypto.openPairwiseMessage(
                        message: message,
                        senderSigningPublicJwk: sender.signingPublicJwk,
                        threadState: activeState
                    )
                    resolvedRecord.currentState = opened.nextState
                    resolvedRecord.messageCache[message.id] = CachedMessageState(
                        body: opened.payload.text,
                        hidden: opened.payload.cover == true,
                        status: "ok"
                    )
                } catch {
                    threadWarnings.append("A ratcheted message from \(sender.displayName) failed verification or decryption.")
                    resolvedRecord.messageCache[message.id] = CachedMessageState(
                        body: error.localizedDescription,
                        hidden: false,
                        status: "invalid"
                    )
                }
            }

            resolvedRecord.processedMessageCount += 1
            resolvedRecord.lastProcessedMessageId = message.id
        }

        threadRecords[thread.id] = resolvedRecord

        let messages = thread.messages.compactMap { message -> DecryptedMessage? in
            let cached = resolvedRecord.messageCache[message.id]
            if !shouldDisplayMessage(message, cached: cached, record: resolvedRecord) {
                return nil
            }

            return DecryptedMessage(
                id: message.id,
                senderId: message.senderId,
                senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                createdAt: message.createdAt,
                body: cached?.body ?? "Local plaintext unavailable for this ratcheted message.",
                status: cached?.status ?? "missing-local-state"
            )
        }

        return ConversationThread(
            id: thread.id,
            title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
            protocolLabel: NotrusCrypto.protocolLabel("pairwise-v2"),
            participants: participants,
            rawThread: thread,
            messages: messages,
            warning: threadWarnings.first,
            supported: true
        )
    }

    private func materializeGroupTreeThread(
        thread: RelayThread,
        usersById: [String: RelayUser],
        participants: [RelayUser],
        identity: LocalIdentity,
        roomKey: Data?,
        warnings: [String]
    ) throws -> ConversationThread {
        var threadWarnings = warnings

        guard let roomKey else {
            let historyRecord = threadRecords[thread.id]
            let messages = thread.messages.compactMap { message -> DecryptedMessage? in
                if !shouldDisplayMessage(message, cached: nil, record: historyRecord) {
                    return nil
                }
                return DecryptedMessage(
                    id: message.id,
                    senderId: message.senderId,
                    senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                    createdAt: message.createdAt,
                    body: "Unable to initialize the group tree state because this Mac could not unlock the current group epoch secret.",
                    status: "missing-room-key"
                )
            }
            return ConversationThread(
                id: thread.id,
                title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
                protocolLabel: NotrusCrypto.protocolLabel("group-tree-v3"),
                participants: participants,
                rawThread: thread,
                messages: messages,
                warning: threadWarnings.first,
                supported: true
            )
        }

        var record = threadRecords[thread.id]
        if record == nil {
            let initialState = try NotrusCrypto.createGroupTreeThreadState(
                participantIds: thread.groupState?.participantIds ?? thread.participantIds,
                roomKey: roomKey,
                startingEpoch: thread.groupState?.epoch ?? 1,
                threadId: thread.id,
                transcriptHash: thread.groupState?.transcriptHash,
                treeHash: thread.groupState?.treeHash
            )
            record = ThreadStoreRecord(
                bootstrapState: nil,
                currentState: nil,
                groupTreeState: initialState,
                lastProcessedMessageId: nil,
                messageCache: [:],
                pendingSentStates: [:],
                processedMessageCount: 0,
                protocolField: "group-tree-v3"
            )
        }

        guard var resolvedRecord = record, let currentState = resolvedRecord.groupTreeState else {
            throw RelayClientError.requestFailed("This group thread is missing its local tree state on this Mac.")
        }

        if
            resolvedRecord.processedMessageCount > thread.messages.count ||
            (
                resolvedRecord.processedMessageCount > 0 &&
                thread.messages[resolvedRecord.processedMessageCount - 1].id != resolvedRecord.lastProcessedMessageId
            )
        {
            resolvedRecord.groupTreeState = try NotrusCrypto.createGroupTreeThreadState(
                participantIds: thread.groupState?.participantIds ?? thread.participantIds,
                roomKey: roomKey,
                startingEpoch: thread.groupState?.epoch ?? 1,
                threadId: thread.id,
                transcriptHash: thread.groupState?.transcriptHash,
                treeHash: thread.groupState?.treeHash
            )
            resolvedRecord.processedMessageCount = 0
            resolvedRecord.lastProcessedMessageId = nil
            threadWarnings.append("Local group tree state was replayed from the latest committed epoch because the transcript changed.")
        }

        for message in thread.messages.dropFirst(resolvedRecord.processedMessageCount) {
            guard let sender = usersById[message.senderId] else {
                resolvedRecord.messageCache[message.id] = CachedMessageState(
                    body: "Sender record missing from directory.",
                    hidden: false,
                    status: "missing-sender"
                )
                resolvedRecord.processedMessageCount += 1
                resolvedRecord.lastProcessedMessageId = message.id
                continue
            }

            if message.senderId == identity.id {
                resolvedRecord.messageCache[message.id] = resolvedRecord.messageCache[message.id] ?? CachedMessageState(
                    body: "Local plaintext unavailable on this Mac for that previously-sent group-tree message.",
                    hidden: false,
                    status: "missing-local-state"
                )
                resolvedRecord.processedMessageCount += 1
                resolvedRecord.lastProcessedMessageId = message.id
                continue
            }

            if
                (message.epoch ?? 1) < currentState.currentEpoch,
                currentState.epochSecrets[String(message.epoch ?? 1)] == nil
            {
                resolvedRecord.messageCache[message.id] = CachedMessageState(
                    body: "This Mac only has the current group epoch secret. Restore a newer native state snapshot to open older group history.",
                    hidden: false,
                    status: "missing-local-state"
                )
                resolvedRecord.processedMessageCount += 1
                resolvedRecord.lastProcessedMessageId = message.id
                continue
            }

            do {
                let opened = try NotrusCrypto.openGroupTreeMessage(
                    message: message,
                    recipientEncryptionRepresentation: identity.encryptionRepresentation,
                    senderEncryptionPublicJwk: sender.encryptionPublicJwk,
                    senderSigningPublicJwk: sender.signingPublicJwk,
                    threadState: resolvedRecord.groupTreeState ?? currentState,
                    userId: identity.id
                )
                resolvedRecord.groupTreeState = opened.nextState
                resolvedRecord.messageCache[message.id] = CachedMessageState(
                    body: opened.payload.text,
                    hidden: opened.payload.cover == true,
                    status: "ok"
                )
            } catch {
                threadWarnings.append("A Group Tree v3 message from \(sender.displayName) failed verification or decryption.")
                resolvedRecord.messageCache[message.id] = CachedMessageState(
                    body: error.localizedDescription,
                    hidden: false,
                    status: "invalid"
                )
            }

            resolvedRecord.processedMessageCount += 1
            resolvedRecord.lastProcessedMessageId = message.id
        }

        threadRecords[thread.id] = resolvedRecord

        let messages = thread.messages.compactMap { message -> DecryptedMessage? in
            let cached = resolvedRecord.messageCache[message.id]
            if !shouldDisplayMessage(message, cached: cached, record: resolvedRecord) {
                return nil
            }

            return DecryptedMessage(
                id: message.id,
                senderId: message.senderId,
                senderName: usersById[message.senderId]?.displayName ?? "Unknown user",
                createdAt: message.createdAt,
                body: cached?.body ?? "Local plaintext unavailable for this Group Tree v3 message.",
                status: cached?.status ?? "missing-local-state"
            )
        }

        return ConversationThread(
            id: thread.id,
            title: resolvedThreadTitle(thread: thread, participants: participants, identityID: identity.id),
            protocolLabel: NotrusCrypto.protocolLabel("group-tree-v3"),
            participants: participants,
            rawThread: thread,
            messages: messages,
            warning: threadWarnings.first,
            supported: true
        )
    }

    private func materializeUnsupportedThread(
        thread: RelayThread,
        participants: [RelayUser],
        usersById: [String: RelayUser],
        title: String,
        protocolName: String,
        reason: String,
        warnings: [String]
    ) -> ConversationThread {
        let historyRecord = threadRecords[thread.id]
        let messages = thread.messages.compactMap { message -> DecryptedMessage? in
            if !shouldDisplayMessage(message, cached: nil, record: historyRecord) {
                return nil
            }
            return DecryptedMessage(
                id: message.id,
                senderId: message.senderId,
                senderName: usersById[message.senderId]?.displayName ?? "Unknown",
                createdAt: message.createdAt,
                body: reason,
                status: "unsupported"
            )
        }

        return ConversationThread(
            id: thread.id,
            title: title,
            protocolLabel: NotrusCrypto.protocolLabel(protocolName),
            participants: participants,
            rawThread: thread,
            messages: messages,
            warning: warnings.first ?? reason,
            supported: false
        )
    }

    private func roomKeyForThread(
        _ thread: RelayThread,
        identity: LocalIdentity,
        usersById: [String: RelayUser]? = nil
    ) throws -> Data {
        guard let envelope = thread.envelopes.first(where: { $0.toUserId == identity.id }) else {
            throw RelayClientError.requestFailed("This Mac does not have a wrapped room key for the selected thread.")
        }

        let directory = usersById ?? users.reduce(into: [String: RelayUser]()) { partial, user in
            partial[user.id] = user
        }
        guard let sender = directory[envelope.fromUserId] else {
            throw RelayClientError.requestFailed("The room-key sender is missing from the relay directory.")
        }

        return try NotrusCrypto.unwrapRoomKeyEnvelope(
            envelope: envelope,
            recipientEncryptionRepresentation: identity.encryptionRepresentation,
            senderEncryptionPublicJwk: sender.encryptionPublicJwk,
            senderSigningPublicJwk: sender.signingPublicJwk
        )
    }

    private func persistThreadStore() throws {
        guard let identity = currentIdentity else {
            return
        }
        try threadStateStore.saveRecords(threadRecords, for: identity)
    }

    private func resolvedThreadTitle(thread: RelayThread, participants: [RelayUser], identityID: String) -> String {
        if let localTitle = threadRecords[thread.id]?.localTitle, !localTitle.isEmpty {
            return localTitle
        }

        if !thread.title.isEmpty {
            return thread.title
        }

        let names = participants
            .filter { $0.id != identityID }
            .map(\.displayName)
            .joined(separator: ", ")
        return names.isEmpty ? "Only this Mac" : names
    }

    private func verifyTransparency(
        entryCount: Int,
        entries: [TransparencyEntry],
        expectedHead: String?,
        expectedSignature: String?,
        signer: TransparencySignerInfo?
    ) async throws -> TransparencyVerificationResult {
        let sortedEntries = entries.sorted { $0.sequence < $1.sequence }
        var previousHash: String? = nil
        var warnings: [String] = []

        for entry in sortedEntries {
            if entry.previousHash != previousHash {
                warnings.append("Transparency log hash chain is inconsistent.")
                break
            }

            let entryHash = SHA256.hash(
                data: Data(
                    """
                    {"createdAt":"\(entry.createdAt)","fingerprint":"\(entry.fingerprint)","kind":"\(entry.kind)","prekeyFingerprint":\(entry.prekeyFingerprint.map(NotrusCrypto.jsonString) ?? "null"),"previousHash":\(entry.previousHash.map(NotrusCrypto.jsonString) ?? "null"),"sequence":\(entry.sequence),"userId":"\(entry.userId)","username":"\(entry.username)"}
                    """.utf8
                )
            ).map { String(format: "%02x", $0) }.joined()

            if entryHash != entry.entryHash {
                warnings.append("Transparency log entry hash verification failed.")
                break
            }

            previousHash = entry.entryHash
        }

        if let expectedHead, previousHash != expectedHead {
            warnings.append("Transparency log head does not match the relay's advertised head.")
        }

        if !verifyTransparencySignature(
            entryCount: entryCount,
            expectedHead: expectedHead,
            expectedSignature: expectedSignature,
            signer: signer
        ) {
            warnings.append("Transparency signer verification failed for the relay's advertised key-directory head.")
        }

        var chainHeads = Set(sortedEntries.map(\.entryHash))
        if let expectedHead {
            chainHeads.insert(expectedHead)
        }

        let pinnedHead = transparencyPins[relayOrigin]
        if let pinnedHead, !chainHeads.contains(pinnedHead) {
            warnings.append("This relay presented a transparency history that does not include the head previously pinned on this Mac.")
        }
        let signerKeyId = signer?.keyId
        let pinnedSignerKeyId = transparencySignerPins[relayOrigin]
        if let pinnedSignerKeyId, let signerKeyId, pinnedSignerKeyId != signerKeyId {
            warnings.append("This relay changed its transparency signing key for the Mac key directory.")
        }

        let witnesses = await fetchWitnessObservations(expectedHead: expectedHead, chainHeads: chainHeads, warnings: &warnings)

        if let expectedHead, warnings.isEmpty {
            transparencyPins[relayOrigin] = expectedHead
            Self.persistPinnedHeads(transparencyPins)
            if let signerKeyId {
                transparencySignerPins[relayOrigin] = signerKeyId
                Self.persistPinnedSignerKeys(transparencySignerPins)
            }
        }

        return TransparencyVerificationResult(
            chainValid: warnings.isEmpty,
            entries: sortedEntries,
            head: expectedHead,
            pinnedHead: pinnedHead,
            pinnedSignerKeyId: pinnedSignerKeyId,
            signerKeyId: signerKeyId,
            warnings: warnings,
            witnesses: witnesses
        )
    }

    private func verifyTransparencySignature(
        entryCount: Int,
        expectedHead: String?,
        expectedSignature: String?,
        signer: TransparencySignerInfo?
    ) -> Bool {
        guard
            let signer,
            signer.algorithm == "ed25519",
            let signature = Data(base64Encoded: expectedSignature ?? ""),
            let publicKeyData = Data(base64Encoded: signer.publicKeyRaw)
        else {
            return false
        }

        do {
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData)
            let payload = Data(transparencyStatementPayload(
                entryCount: entryCount,
                expectedHead: expectedHead,
                signerKeyId: signer.keyId
            ).utf8)
            return publicKey.isValidSignature(signature, for: payload)
        } catch {
            return false
        }
    }

    private func transparencyStatementPayload(
        entryCount: Int,
        expectedHead: String?,
        signerKeyId: String
    ) -> String {
        #"{"entryCount":"# +
        "\(entryCount)" +
        #","signerKeyId":"\#(signerKeyId)","transparencyHead":"# +
        (expectedHead.map(NotrusCrypto.jsonString) ?? "null") +
        "}"
    }

    private func fetchWitnessObservations(
        expectedHead: String?,
        chainHeads: Set<String>,
        warnings: inout [String]
    ) async -> [WitnessObservation] {
        let relayOrigin = self.relayOrigin
        var observations: [WitnessObservation] = []

        for origin in witnessOrigins {
            do {
                guard
                    let url = URL(string: "/api/witness/head?relayOrigin=\(relayOrigin.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? relayOrigin)", relativeTo: URL(string: origin))
                else {
                    observations.append(WitnessObservation(origin: origin, entryCount: nil, head: nil, observedAt: nil, status: "unreachable"))
                    continue
                }

                var request = URLRequest(url: url)
                request.timeoutInterval = TransportSecurityPolicy.witnessTimeout
                let (data, _) = try await TransportSecurityPolicy.session().data(for: request)
                let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any]
                let latest = payload?["latest"] as? [String: Any]
                let witnessHead = latest?["transparencyHead"] as? String
                let entryCount = latest?["entryCount"] as? Int
                let observedAt = latest?["observedAt"] as? String

                let status: String
                if witnessHead == expectedHead {
                    status = "current"
                } else if let witnessHead, chainHeads.contains(witnessHead) {
                    status = "lagging"
                } else if witnessHead != nil {
                    status = "conflict"
                    warnings.append("Witness \(origin) reported a transparency head that does not appear in the relay's current chain.")
                } else {
                    status = "missing"
                }

                observations.append(
                    WitnessObservation(
                        origin: origin,
                        entryCount: entryCount,
                        head: witnessHead,
                        observedAt: observedAt,
                        status: status
                    )
                )
            } catch {
                observations.append(WitnessObservation(origin: origin, entryCount: nil, head: nil, observedAt: nil, status: "unreachable"))
            }
        }

        return observations
    }

    private static func loadPinnedHeads() -> [String: String] {
        guard
            let raw = UserDefaults.standard.data(forKey: "NotrusMac.transparencyPins"),
            let decoded = try? JSONDecoder().decode([String: String].self, from: raw)
        else {
            return [:]
        }

        return decoded
    }

    private static func persistPinnedHeads(_ pins: [String: String]) {
        let encoder = JSONEncoder()
        if let data = try? encoder.encode(pins) {
            UserDefaults.standard.set(data, forKey: "NotrusMac.transparencyPins")
        }
    }

    private static func loadPinnedSignerKeys() -> [String: String] {
        guard
            let raw = UserDefaults.standard.data(forKey: "NotrusMac.transparencySignerPins"),
            let decoded = try? JSONDecoder().decode([String: String].self, from: raw)
        else {
            return [:]
        }

        return decoded
    }

    private static func persistPinnedSignerKeys(_ pins: [String: String]) {
        let encoder = JSONEncoder()
        if let data = try? encoder.encode(pins) {
            UserDefaults.standard.set(data, forKey: "NotrusMac.transparencySignerPins")
        }
    }

    private static func bootstrapRelayOrigin(_ storedOrigin: String?) -> String {
        let trimmed = storedOrigin?.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let trimmed, !trimmed.isEmpty else {
            return defaultRemoteRelayOrigin
        }
        return isBootstrapLocalRelay(trimmed) ? defaultRemoteRelayOrigin : trimmed
    }

    private static func isBootstrapLocalRelay(_ origin: String) -> Bool {
        let trimmed = origin.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed == defaultLocalRelayOrigin || trimmed == "http://localhost:3000"
    }

    private var transparencyWarningsAreResettable: Bool {
        !transparency.chainValid &&
            !transparency.warnings.isEmpty &&
            transparency.warnings.allSatisfy { Self.resettableTransparencyWarnings.contains($0) }
    }
}
