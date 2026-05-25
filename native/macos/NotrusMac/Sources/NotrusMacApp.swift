import AppKit
import SwiftUI
import UniformTypeIdentifiers
import UserNotifications

private extension Notification.Name {
    static let notrusFocusSearch = Notification.Name("NotrusMac.FocusSearch")
    static let notrusOpenThreadFromNotification = Notification.Name("NotrusMac.OpenThreadFromNotification")
    static let notrusCallNotificationAction = Notification.Name("NotrusMac.CallNotificationAction")
}

private let notrusCallCategoryIdentifier = "notrus-call"
private let notrusCallAnswerActionIdentifier = "notrus-call-answer"
private let notrusCallDeclineActionIdentifier = "notrus-call-decline"
private let notrusCallsDetailSelectionId = "__notrus_calls__"

enum NotrusHapticFeedback {
    static func perform(
        _ pattern: NSHapticFeedbackManager.FeedbackPattern = .generic,
        enabled: Bool
    ) {
        guard enabled else { return }
        NSHapticFeedbackManager.defaultPerformer.perform(pattern, performanceTime: .default)
    }
}

private func statusMessageNeedsSuccessHaptic(_ message: String) -> Bool {
    let lowercased = message.lowercased()
    return ["exported ", "imported ", "restored ", "saved "].contains { lowercased.contains($0) }
}

final class NotrusMacNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = NotrusMacNotificationDelegate()

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        if response.actionIdentifier == notrusCallAnswerActionIdentifier ||
            response.actionIdentifier == notrusCallDeclineActionIdentifier {
            let userInfo = response.notification.request.content.userInfo
            DispatchQueue.main.async {
                NotificationCenter.default.post(
                    name: .notrusCallNotificationAction,
                    object: [
                        "action": response.actionIdentifier,
                        "threadId": userInfo["threadId"] as? String ?? "",
                        "callId": userInfo["callId"] as? String ?? "",
                    ]
                )
            }
            completionHandler()
            return
        }
        if let threadId = response.notification.request.content.userInfo["threadId"] as? String {
            DispatchQueue.main.async {
                NotificationCenter.default.post(name: .notrusOpenThreadFromNotification, object: threadId)
            }
        }
        completionHandler()
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([])
    }
}

final class NotrusMacAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        let center = UNUserNotificationCenter.current()
        let answer = UNNotificationAction(
            identifier: notrusCallAnswerActionIdentifier,
            title: "Answer",
            options: [.foreground]
        )
        let decline = UNNotificationAction(
            identifier: notrusCallDeclineActionIdentifier,
            title: "Decline",
            options: [.destructive]
        )
        let callCategory = UNNotificationCategory(
            identifier: notrusCallCategoryIdentifier,
            actions: [answer, decline],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([callCategory])
        center.delegate = NotrusMacNotificationDelegate.shared
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

@main
struct NotrusMacApp: App {
    @NSApplicationDelegateAdaptor(NotrusMacAppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel()
    @AppStorage("NotrusMac.appearanceMode") private var appearanceModeRaw = AppAppearanceMode.system.rawValue

    init() {
        NSApplication.shared.applicationIconImage = NotrusBrandAssets.applicationIcon()
        UNUserNotificationCenter.current().delegate = NotrusMacNotificationDelegate.shared
    }

    var body: some Scene {
        WindowGroup("Notrus") {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 1080, minHeight: 760)
                .tint(NotrusPalette.accent)
                .preferredColorScheme(AppAppearanceMode(rawValue: appearanceModeRaw)?.colorScheme)
                .task {
                    await model.bootstrap()
                }
        }
        .commands {
            NotrusCommands(model: model)
        }
    }
}

struct NotrusCommands: Commands {
    @ObservedObject var model: AppModel

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Thread") {
                model.presentComposer()
            }
            .keyboardShortcut("n")
            .disabled(model.currentIdentity == nil || model.localVaultLocked)
        }

        CommandGroup(after: .appSettings) {
            Button("Account Center…") {
                model.accountCenterPresented = true
            }
            .keyboardShortcut(",", modifiers: .command)
        }

        CommandMenu("Notrus") {
            Button("Sync Now") {
                Task {
                    await model.syncNow()
                }
            }
            .keyboardShortcut("r", modifiers: .command)
            .disabled(model.currentIdentity == nil || model.localVaultLocked)

            Button("Find") {
                NotificationCenter.default.post(name: .notrusFocusSearch, object: nil)
            }
            .keyboardShortcut("f", modifiers: .command)

            Divider()

            Button("Lock Vault") {
                model.lockLocalVault()
            }
            .keyboardShortcut("l", modifiers: .command)
            .disabled(model.localVaultLocked || !model.hasProfiles)
        }
    }
}

enum AppAppearanceMode: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system:
            return "System"
        case .light:
            return "Light"
        case .dark:
            return "Dark"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system:
            return nil
        case .light:
            return .light
        case .dark:
            return .dark
        }
    }
}

enum NotrusPalette {
    static let accent = adaptive(light: rgb(0.09, 0.63, 0.67), dark: rgb(0.33, 0.79, 0.85))
    static let accentSoft = adaptive(light: rgb(0.79, 0.91, 0.98), dark: rgb(0.15, 0.24, 0.32))
    static let amber = adaptive(light: rgb(0.77, 0.60, 0.18), dark: rgb(0.95, 0.82, 0.42))
    static let rose = adaptive(light: rgb(0.78, 0.31, 0.39), dark: rgb(0.96, 0.49, 0.58))
    static let ink = adaptive(light: rgb(0.10, 0.12, 0.17), dark: rgb(0.93, 0.95, 0.97))
    static let muted = adaptive(light: rgb(0.34, 0.39, 0.46), dark: rgb(0.68, 0.73, 0.79))
    static let mutedSoft = adaptive(light: rgb(0.47, 0.52, 0.58), dark: rgb(0.54, 0.60, 0.66))
    static let canvas = adaptive(light: rgb(0.95, 0.97, 0.995), dark: rgb(0.05, 0.07, 0.11))
    static let panel = adaptive(light: rgba(0.97, 0.985, 1.0, 0.88), dark: rgba(0.08, 0.12, 0.18, 0.88))
    static let panelStrong = adaptive(light: rgba(0.99, 0.995, 1.0, 0.95), dark: rgba(0.11, 0.16, 0.23, 0.95))
    static let hairline = adaptive(light: rgba(0.15, 0.21, 0.30, 0.12), dark: rgba(0.75, 0.86, 1.0, 0.14))
    static let depth = adaptive(light: rgb(0.17, 0.26, 0.37), dark: rgb(0.20, 0.32, 0.47))
    static let backdropStart = adaptive(light: rgb(0.94, 0.97, 1.0), dark: rgb(0.04, 0.07, 0.11))
    static let backdropMid = adaptive(light: rgb(0.90, 0.95, 1.0), dark: rgb(0.06, 0.10, 0.15))
    static let backdropEnd = adaptive(light: rgb(0.95, 0.98, 1.0), dark: rgb(0.08, 0.13, 0.20))

    private static func adaptive(light: NSColor, dark: NSColor) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            switch appearance.bestMatch(from: [.darkAqua, .vibrantDark, .aqua, .vibrantLight]) {
            case .darkAqua, .vibrantDark:
                return dark
            default:
                return light
            }
        })
    }

    private static func rgb(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat) -> NSColor {
        NSColor(srgbRed: red, green: green, blue: blue, alpha: 1)
    }

    private static func rgba(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat, _ alpha: CGFloat) -> NSColor {
        NSColor(srgbRed: red, green: green, blue: blue, alpha: alpha)
    }
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage("NotrusMac.lockOnBackground") private var lockOnBackground = true

    var body: some View {
        ZStack {
            AppBackdrop()

            Group {
                if model.localVaultLocked {
                    VaultUnlockView()
                } else if model.currentIdentity == nil {
                    OnboardingView()
                } else {
                    WorkspaceView()
                }
            }
            .padding(24)
        }
        .sheet(isPresented: $model.composePresented) {
            ComposeThreadSheet()
                .environmentObject(model)
        }
        .sheet(isPresented: $model.accountCenterPresented) {
            AccountCenterSheet()
                .environmentObject(model)
        }
        .overlay {
            if let message = model.blockingBusyMessage {
                BusyOverlay(message: message)
            }
        }
        .overlay {
            if lockOnBackground && scenePhase != .active && model.currentIdentity != nil {
                Color.black.opacity(0.18)
                    .overlay {
                        Label("Notrus is hidden while inactive", systemImage: "lock.shield")
                            .font(.headline)
                            .padding(14)
                            .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                    .ignoresSafeArea()
            }
        }
        .alert("Notrus", isPresented: Binding(
            get: { model.errorMessage != nil },
            set: { newValue in
                if !newValue {
                    model.errorMessage = nil
                }
            }
        )) {
            Button("Close", role: .cancel) {
                model.errorMessage = nil
            }
        } message: {
            Text(model.errorMessage ?? "Unknown error")
        }
        .onChange(of: model.errorMessage) { message in
            if message != nil {
                NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
            }
        }
        .onChange(of: model.statusMessage) { message in
            if statusMessageNeedsSuccessHaptic(message) {
                NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
            }
        }
        .onChange(of: scenePhase) { newPhase in
            guard lockOnBackground else {
                return
            }
            if newPhase == .background, model.currentIdentity != nil {
                model.lockLocalVault()
            }
        }
    }
}

struct AppBackdrop: View {
    var body: some View {
        LinearGradient(
            colors: [NotrusPalette.backdropStart, NotrusPalette.canvas],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
        .ignoresSafeArea()
    }
}

struct GlassPanel<Content: View>: View {
    let padding: CGFloat
    @ViewBuilder let content: Content

    init(padding: CGFloat = 22, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    var body: some View {
        content
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [NotrusPalette.panelStrong, NotrusPalette.panel],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(NotrusPalette.hairline, lineWidth: 1)
            )
            .shadow(color: NotrusPalette.depth.opacity(0.18), radius: 14, x: 0, y: 8)
    }
}

struct BusyOverlay: View {
    let message: String

    var body: some View {
        ZStack {
            Color.black.opacity(0.12)
                .ignoresSafeArea()

            GlassPanel(padding: 24) {
                HStack(spacing: 14) {
                    ZStack {
                        ProgressView()
                            .controlSize(.large)
                        NotrusLogoMark(size: 34)
                            .scaleEffect(0.58)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Working securely")
                            .font(.system(size: 17, weight: .bold, design: .rounded))
                            .foregroundStyle(NotrusPalette.ink)
                        Text(message)
                            .font(.callout)
                            .foregroundStyle(NotrusPalette.muted)
                            .lineLimit(2)
                    }
                }
            }
            .frame(width: 360)
        }
        .transition(.opacity)
    }
}

struct HeroPill: View {
    let label: String

    var body: some View {
        Text(label.uppercased())
            .font(.system(size: 11, weight: .semibold, design: .rounded))
            .tracking(1.3)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(NotrusPalette.accentSoft, in: Capsule())
            .foregroundStyle(NotrusPalette.ink)
    }
}

struct MetricTile: View {
    let value: String
    let label: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(value)
                .font(.system(size: 22, weight: .bold, design: .rounded))
                .foregroundStyle(NotrusPalette.ink)
            Text(label)
                .font(.system(size: 11, weight: .medium, design: .rounded))
                .foregroundStyle(NotrusPalette.muted)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

struct OnboardingView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 24) {
                    heroPanel
                    setupPanel
                }
                VStack(spacing: 24) {
                    heroPanel
                    setupPanel
                }
            }
        }
    }

    private var heroPanel: some View {
        GlassPanel(padding: 30) {
            VStack(alignment: .leading, spacing: 22) {
                NotrusBrandLockup(title: "Notrus", subtitle: "Native secure messaging")
                HeroPill(label: "Native Product Vault")

                VStack(alignment: .leading, spacing: 12) {
                    Text("A finished Mac messenger with native key custody, portable recovery, and a relay that only ever sees ciphertext.")
                        .font(.system(size: 42, weight: .bold, design: .rounded))
                        .foregroundStyle(NotrusPalette.ink)
                    Text("Notrus now keeps its profile catalog in a device-authenticated native vault, supports portable recovery archives for deliberate account transfer, and treats new contacts as unverified until you review them.")
                        .font(.system(size: 16, weight: .medium, design: .rounded))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 14) {
                    MetricTile(value: "Vault", label: "Device-protected local storage")
                    MetricTile(value: "E2EE", label: "Ciphertext-only relay path")
                    MetricTile(value: "Mac", label: "Built for a desktop workflow")
                }

                VStack(alignment: .leading, spacing: 14) {
                    SecurityBullet(
                        title: "Portable native profiles",
                        subtitle: "New accounts are created for the Mac app itself, sealed with local device protection, and only exported when you deliberately create an encrypted recovery archive."
                    )
                    SecurityBullet(
                        title: "Direct relay control",
                        subtitle: "The app syncs, creates threads, and sends signed ciphertext without a bridge layer in the middle."
                    )
                    SecurityBullet(
                        title: "Legacy hardware support",
                        subtitle: "Older Secure Enclave-pinned profiles still load locally, while new portable profiles remove the bridge and testing friction."
                    )
                }

                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(maxWidth: .infinity)
    }

    private var setupPanel: some View {
        GlassPanel(padding: 28) {
            VStack(alignment: .leading, spacing: 18) {
                Text("Create your native identity")
                    .font(.system(size: 28, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)

                Text("Start with the relay address, then create the first device-protected Mac profile or import a recovery archive.")
                    .foregroundStyle(.secondary)

                LabeledField(label: "Relay") {
                    TextField("https://relay.example.com or http://127.0.0.1:3000", text: $model.relayOrigin)
                        .textFieldStyle(.roundedBorder)
                        .onChange(of: model.relayOrigin) { _ in
                            model.persistRelayOrigin()
                        }
                }

                LabeledField(label: "Display name") {
                    TextField("Display name", text: $model.onboardingDisplayName)
                        .textFieldStyle(.roundedBorder)
                }

                LabeledField(label: "Username") {
                    TextField("username", text: $model.onboardingUsername)
                        .textFieldStyle(.roundedBorder)
                }

                Button {
                    Task {
                        await model.createIdentity()
                    }
                } label: {
                    HStack {
                        Image(systemName: "lock.shield")
                        Text(model.isBusy ? "Creating profile..." : "Create Native Identity")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(model.isBusy)

                Button {
                    model.accountCenterPresented = true
                } label: {
                    HStack {
                        Image(systemName: "square.and.arrow.down")
                        Text("Import Recovery Archive")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(model.isBusy)

                StatusStrip(text: model.protocolProgramSummary.note, tone: model.protocolBannerTone)
                StatusStrip(text: model.statusMessage, tone: .neutral)

                VStack(alignment: .leading, spacing: 10) {
                    Text("What happens next")
                        .font(.headline)
                    Text("New profiles use a device-authenticated encrypted vault on this Mac. Contacts start unverified, key changes become visible security events, and only explicit recovery archives are moveable.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 0)
            }
        }
        .frame(maxWidth: 460)
    }
}

struct VaultUnlockView: View {
    @EnvironmentObject private var model: AppModel
    @State private var confirmResetPresented = false

    var body: some View {
        ScrollView {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 24) {
                    unlockHeroPanel
                    unlockActionPanel
                }
                VStack(spacing: 24) {
                    unlockHeroPanel
                    unlockActionPanel
                }
            }
        }
    }

    private var unlockHeroPanel: some View {
        GlassPanel(padding: 30) {
            VStack(alignment: .leading, spacing: 22) {
                NotrusBrandLockup(title: "Notrus", subtitle: "Device-protected local vault")
                HeroPill(label: "Device Unlock")
                Text("Your local Notrus vault is locked.")
                    .font(.system(size: 40, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Text("Unlock with local device authentication to reopen accounts, ratchet state, and contact verification records on this Mac.")
                    .font(.system(size: 16, weight: .medium, design: .rounded))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 14) {
                    MetricTile(value: "Local", label: "Unlock protects app access")
                    MetricTile(value: "This Mac", label: "Vault key is device-only")
                    MetricTile(value: "Review", label: "Security events stay local")
                }

                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(maxWidth: .infinity)
    }

    private var unlockActionPanel: some View {
        GlassPanel(padding: 28) {
            VStack(alignment: .leading, spacing: 18) {
                Text("Unlock Notrus")
                    .font(.system(size: 28, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Text("This uses Touch ID or macOS device authentication to open the local encrypted vault. It does not verify your contacts or replace message-layer identity.")
                    .foregroundStyle(.secondary)

                Button {
                    Task {
                        await model.unlockLocalVault()
                    }
                } label: {
                    HStack {
                        Image(systemName: "touchid")
                        Text(model.isBusy ? "Unlocking..." : "Unlock Local Vault")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(PrimaryActionButtonStyle())
                .disabled(model.isBusy)

                Button("Reset Local Vault") {
                    confirmResetPresented = true
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(model.isBusy)

                StatusStrip(text: model.statusMessage, tone: .neutral)
                StatusStrip(
                    text: "Use reset only if this Mac can no longer reopen the old local vault. Reset clears local accounts, thread state, and contact verification data from this machine.",
                    tone: .warning
                )
                Spacer(minLength: 0)
            }
        }
        .frame(maxWidth: 460)
        .alert("Reset Local Vault?", isPresented: $confirmResetPresented) {
            Button("Cancel", role: .cancel) {}
            Button("Reset", role: .destructive) {
                Task {
                    await model.resetLocalVault()
                }
            }
        } message: {
            Text("This deletes the local Notrus vault, cached thread state, and contact verification records on this Mac. Use it only if the old vault cannot be reopened and you plan to import a recovery archive or start fresh.")
        }
    }
}

struct SecurityBullet: View {
    let title: String
    let subtitle: String

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Circle()
                .fill(NotrusPalette.accent)
                .frame(width: 10, height: 10)
                .padding(.top, 7)

            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 16, weight: .semibold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Text(subtitle)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

struct LabeledField<Content: View>: View {
    let label: String
    @ViewBuilder let content: Content

    init(label: String, @ViewBuilder content: () -> Content) {
        self.label = label
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label)
                .font(.system(size: 12, weight: .semibold, design: .rounded))
                .foregroundStyle(.secondary)
            content
        }
    }
}

struct WorkspaceView: View {
    @EnvironmentObject private var model: AppModel
    @State private var threadSearchText = ""
    @State private var callFullscreenVisible = false
    @FocusState private var threadSearchFocused: Bool

    var body: some View {
        ZStack {
            NavigationSplitView {
                sidebar
                    .navigationSplitViewColumnWidth(min: 250, ideal: 300, max: 360)
            } content: {
                threadList
                    .navigationSplitViewColumnWidth(min: 280, ideal: 340, max: 440)
            } detail: {
                detailPane
            }
            .navigationSplitViewStyle(.balanced)
            .safeAreaInset(edge: .bottom) {
                if let call = model.activeCall, !callFullscreenVisible {
                    MacCompactCallPill(call: call) {
                        callFullscreenVisible = true
                    }
                    .padding(.vertical, 10)
                    .padding(.horizontal, 18)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }

            if callFullscreenVisible, let call = model.activeCall {
                MacFullScreenCallView(
                    call: call,
                    minimize: { callFullscreenVisible = false }
                )
                .transition(.opacity)
                .zIndex(4)
            }
        }
        .onChange(of: model.activeCall?.callId) { callId in
            callFullscreenVisible = callId != nil
        }
        .onReceive(NotificationCenter.default.publisher(for: .notrusFocusSearch)) { _ in
            threadSearchFocused = true
        }
        .onReceive(NotificationCenter.default.publisher(for: .notrusOpenThreadFromNotification)) { notification in
            if let threadId = notification.object as? String {
                model.selectedThreadID = threadId
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .notrusCallNotificationAction)) { notification in
            guard
                let payload = notification.object as? [String: String],
                let action = payload["action"]
            else {
                return
            }
            if let threadId = payload["threadId"], !threadId.isEmpty {
                model.selectedThreadID = threadId
            }
            callFullscreenVisible = true
            Task {
                if action == notrusCallAnswerActionIdentifier {
                    await model.acceptActiveCall()
                } else if action == notrusCallDeclineActionIdentifier {
                    await model.declineActiveCall()
                }
            }
        }
        .onAppear {
            model.setMacAppActive(NSApplication.shared.isActive)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            model.setMacAppActive(true)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            model.setMacAppActive(false)
        }
        .toolbar {
            ToolbarItemGroup {
                Button("Sync") {
                    Task {
                        await model.syncNow()
                    }
                }
                Button("Lock") {
                    model.lockLocalVault()
                }
                .keyboardShortcut("l", modifiers: .command)
                Button("New Thread") {
                    model.presentComposer()
                }
                .keyboardShortcut("n", modifiers: .command)
                Button("Account Center") {
                    model.accountCenterPresented = true
                }
                .keyboardShortcut(",", modifiers: .command)
            }
        }
    }

    private var filteredThreads: [ConversationThread] {
        let query = threadSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            return model.threads
        }
        let normalized = query.lowercased()
        return model.threads.filter { thread in
            if thread.title.lowercased().contains(normalized) {
                return true
            }
            if thread.participants.contains(where: {
                $0.displayName.lowercased().contains(normalized) || $0.username.lowercased().contains(normalized)
            }) {
                return true
            }
            if thread.messages.contains(where: {
                $0.body.lowercased().contains(normalized) ||
                    $0.senderName.lowercased().contains(normalized) ||
                    $0.createdAt.lowercased().contains(normalized)
            }) {
                return true
            }
            return false
        }
    }

    private var filteredArchivedThreads: [ConversationThread] {
        let query = threadSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            return model.archivedThreads
        }
        let normalized = query.lowercased()
        return model.archivedThreads.filter { thread in
            if thread.title.lowercased().contains(normalized) {
                return true
            }
            if thread.participants.contains(where: {
                $0.displayName.lowercased().contains(normalized) || $0.username.lowercased().contains(normalized)
            }) {
                return true
            }
            if thread.messages.contains(where: {
                $0.body.lowercased().contains(normalized) ||
                    $0.senderName.lowercased().contains(normalized) ||
                    $0.createdAt.lowercased().contains(normalized)
            }) {
                return true
            }
            return false
        }
    }

    private var sidebar: some View {
        List {
            if let identity = model.currentIdentity {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(identity.displayName)
                            .font(.headline)
                        Text("@\(identity.username)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(identity.fingerprint)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .textSelection(.enabled)

                    HStack {
                        Label("\(model.visibleContactRecords.count)", systemImage: "person.2")
                        Spacer()
                        Label("\(model.threads.count)", systemImage: "message")
                        if !model.archivedThreads.isEmpty {
                            Spacer()
                            Label("\(model.archivedThreads.count)", systemImage: "archivebox")
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            }

            Section("Relay") {
                TextField("Relay URL", text: $model.relayOrigin)
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: model.relayOrigin) { _ in
                        model.persistRelayOrigin()
                    }

                TextField("Witness origins", text: $model.witnessOriginsText, axis: .vertical)
                    .lineLimit(1...2)
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: model.witnessOriginsText) { _ in
                        model.persistWitnessOrigins()
                    }

                Label(
                    TransportSecurityPolicy.isLocalDevelopmentOrigin(model.relayOrigin)
                        ? "Localhost HTTP only for local development"
                        : "Remote relay requires HTTPS",
                    systemImage: "lock.shield"
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            Section("Trust") {
                Label(model.protocolProgramSummary.note, systemImage: model.protocolBannerTone == .warning ? "exclamationmark.shield" : "checkmark.shield")
                    .font(.caption)
                    .foregroundStyle(model.protocolBannerTone == .warning ? Color.orange : .secondary)

                if !model.transparency.chainValid {
                    Label(model.transparency.warnings.first ?? "Transparency verification needs attention.", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Button("Reset Transparency Trust") {
                        Task {
                            await model.resetTransparencyTrust()
                        }
                    }
                }

                if model.hasPendingSecurityActions {
                    Label("Contact security review required", systemImage: "xmark.octagon.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }

            Section("Calls") {
                Button {
                    model.selectedThreadID = notrusCallsDetailSelectionId
                } label: {
                    Label("Calls", systemImage: "phone")
                }
            }

            Section {
                Button("Account Center…") {
                    model.accountCenterPresented = true
                }
            }
        }
        .listStyle(.sidebar)
    }

    private var threadList: some View {
        VStack(spacing: 0) {
            MacSidebarSearchField(text: $threadSearchText, focused: $threadSearchFocused)
                .padding(.horizontal, 12)
                .padding(.vertical, 10)

            Group {
                if model.threads.isEmpty && model.archivedThreads.isEmpty {
                    ThreadEmptyState()
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                        .padding(20)
                } else {
                List(selection: $model.selectedThreadID) {
                    Section("Chats") {
                        ForEach(filteredThreads) { thread in
                            ThreadRow(thread: thread)
                                .tag(thread.id)
                                .contextMenu {
                                    Button("Open") {
                                        model.selectedThreadID = thread.id
                                    }
                                    Button("Archive Conversation") {
                                        Task {
                                            await model.archiveConversation(thread.id)
                                        }
                                    }
                                    Button(model.isThreadMuted(thread.id) ? "Unmute Notifications" : "Mute Notifications") {
                                        model.toggleConversationMuted(thread.id)
                                    }
                                    Button("Delete Local History", role: .destructive) {
                                        Task {
                                            await model.deleteConversationLocally(thread.id)
                                        }
                                    }
                                }
                        }
                    }
                    if !filteredArchivedThreads.isEmpty {
                        Section("Archived") {
                            ForEach(filteredArchivedThreads) { thread in
                                ThreadRow(thread: thread)
                                    .tag(thread.id)
                                    .contextMenu {
                                        Button("Open") {
                                            model.selectedThreadID = thread.id
                                        }
                                        Button("Restore Conversation") {
                                            Task {
                                                await model.restoreConversation(thread.id)
                                            }
                                        }
                                        Button(model.isThreadMuted(thread.id) ? "Unmute Notifications" : "Mute Notifications") {
                                            model.toggleConversationMuted(thread.id)
                                        }
                                        Button("Delete Local History", role: .destructive) {
                                            Task {
                                                await model.deleteConversationLocally(thread.id)
                                            }
                                        }
                                    }
                            }
                        }
                    }
                }
                .listStyle(.inset)
                }
            }
        }
    }

    private var detailPane: some View {
        Group {
            if model.selectedThreadID == notrusCallsDetailSelectionId {
                MacCallsView()
                    .padding(16)
            } else if let thread = model.selectedThread {
                ConversationView(thread: thread)
                    .id(thread.id)
                    .padding(16)
            } else {
                EmptyDetailPane()
                    .padding(24)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(NotrusPalette.panel.opacity(0.92))
    }
}

struct MacSidebarSearchField: View {
    @Binding var text: String
    let focused: FocusState<Bool>.Binding

    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(.secondary)
                .frame(width: 16)

            TextField("Search chats", text: $text)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .focused(focused)

            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityLabel("Clear search")
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 10)
        .frame(height: 30)
        .background(.quaternary.opacity(0.55), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(.separator.opacity(0.32), lineWidth: 0.7)
        )
    }
}

struct SidebarIdentityCard: View {
    let identity: LocalIdentity
    let contactsCount: Int
    let threadsCount: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 14) {
                    identityAvatar
                    identityText
                    Spacer(minLength: 0)
                }
                VStack(alignment: .leading, spacing: 14) {
                    identityAvatar
                    identityText
                }
            }

            HStack(spacing: 10) {
                MiniStat(label: "Contacts", value: "\(contactsCount)")
                MiniStat(label: "Threads", value: "\(threadsCount)")
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Fingerprint")
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .foregroundStyle(.secondary)
                Text(identity.fingerprint)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .foregroundStyle(NotrusPalette.ink)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(14)
            .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        }
    }

    private var identityAvatar: some View {
        NotrusLogoMark(size: 54)
    }

    private var identityText: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(identity.displayName)
                .font(.system(size: 24, weight: .bold, design: .rounded))
                .foregroundStyle(NotrusPalette.ink)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            Text("@\(identity.username)")
                .foregroundStyle(.secondary)
                .lineLimit(1)
            StorageBadge(storageMode: identity.storageMode)
        }
    }
}

struct MiniStat: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value)
                .font(.system(size: 18, weight: .bold, design: .rounded))
                .foregroundStyle(NotrusPalette.ink)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(label)
                .font(.system(size: 11, weight: .medium, design: .rounded))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

struct StorageBadge: View {
    let storageMode: String?

    var body: some View {
        Text(label)
            .font(.system(size: 10, weight: .semibold, design: .rounded))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(backgroundColor, in: Capsule())
            .foregroundStyle(foregroundColor)
            .lineLimit(1)
    }

    private var label: String {
        switch storageMode {
        case "secure-enclave-v1":
            return "Legacy Hardware"
        case "device-vault-v2":
            return "Device Vault"
        default:
            return "Recovery Import"
        }
    }

    private var backgroundColor: Color {
        switch storageMode {
        case "secure-enclave-v1":
            return NotrusPalette.amber.opacity(0.18)
        case "device-vault-v2":
            return NotrusPalette.accentSoft
        default:
            return NotrusPalette.panel
        }
    }

    private var foregroundColor: Color {
        switch storageMode {
        case "secure-enclave-v1":
            return NotrusPalette.amber
        case "device-vault-v2":
            return NotrusPalette.ink
        default:
            return .secondary
        }
    }
}

struct ProfileSwitcherCard: View {
    let profiles: [LocalIdentity]
    let currentProfileId: String?
    let isBusy: Bool
    let openAccountCenter: () -> Void
    let switchProfile: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Local Profiles")
                    .font(.system(size: 16, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Spacer()
                Button("Manage") {
                    openAccountCenter()
                }
                .buttonStyle(.plain)
                .foregroundStyle(NotrusPalette.accent)
            }

            if profiles.isEmpty {
                Text("Create or import the first Mac profile to begin.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                VStack(spacing: 10) {
                    ForEach(profiles, id: \.id) { profile in
                        Button {
                            guard profile.id != currentProfileId else {
                                openAccountCenter()
                                return
                            }
                            switchProfile(profile.id)
                        } label: {
                            ViewThatFits(in: .horizontal) {
                                HStack(alignment: .center, spacing: 12) {
                                    profileIndicator(isActive: profile.id == currentProfileId)
                                    profileSummary(profile)
                                    Spacer(minLength: 8)
                                    StorageBadge(storageMode: profile.storageMode)
                                }
                                VStack(alignment: .leading, spacing: 10) {
                                    HStack(alignment: .center, spacing: 12) {
                                        profileIndicator(isActive: profile.id == currentProfileId)
                                        profileSummary(profile)
                                    }
                                    StorageBadge(storageMode: profile.storageMode)
                                }
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                RoundedRectangle(cornerRadius: 16, style: .continuous)
                                    .fill(profile.id == currentProfileId ? NotrusPalette.accentSoft.opacity(0.92) : NotrusPalette.panelStrong)
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(isBusy)
                    }
                }
            }
        }
        .padding(16)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private func profileIndicator(isActive: Bool) -> some View {
        Circle()
            .fill(isActive ? NotrusPalette.accent : NotrusPalette.panel)
            .frame(width: 12, height: 12)
    }

    private func profileSummary(_ profile: LocalIdentity) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(profile.displayName)
                .font(.system(size: 14, weight: .semibold, design: .rounded))
                .foregroundStyle(NotrusPalette.ink)
                .lineLimit(2)
            Text("@\(profile.username)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }
}

struct SecurityCenterCard: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Security Review")
                    .font(.system(size: 16, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Spacer()
                Text(model.hasPendingSecurityActions ? "Action needed" : "Up to date")
                    .font(.system(size: 11, weight: .semibold, design: .rounded))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(
                        model.hasPendingSecurityActions ? NotrusPalette.amber.opacity(0.18) : NotrusPalette.accentSoft,
                        in: Capsule()
                    )
                    .foregroundStyle(model.hasPendingSecurityActions ? NotrusPalette.amber : NotrusPalette.ink)
            }

            Text(
                model.activeSecurityEvents.first?.message ??
                "New contacts begin unverified, and any identity-key change becomes a visible security event on this Mac."
            )
            .font(.callout)
            .foregroundStyle(.secondary)

            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) {
                    MiniStat(
                        label: "Pending",
                        value: "\(model.activeSecurityEvents.filter { $0.dismissedAt == nil }.count)"
                    )
                    MiniStat(
                        label: "Verified",
                        value: "\(model.visibleContactRecords.filter { $0.status == .verified }.count)"
                    )
                }
                VStack(spacing: 10) {
                    MiniStat(
                        label: "Pending",
                        value: "\(model.activeSecurityEvents.filter { $0.dismissedAt == nil }.count)"
                    )
                    MiniStat(
                        label: "Verified",
                        value: "\(model.visibleContactRecords.filter { $0.status == .verified }.count)"
                    )
                }
            }

            if let event = model.activeSecurityEvents.first {
                SecurityEventRow(event: event, compact: true)
            }
        }
        .padding(16)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

struct TrustBadge: View {
    let status: ContactTrustStatus?

    var body: some View {
        Text(label)
            .font(.system(size: 10, weight: .semibold, design: .rounded))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(background, in: Capsule())
            .foregroundStyle(foreground)
    }

    private var label: String {
        switch status {
        case .verified:
            return "Verified"
        case .changed:
            return "Changed"
        default:
            return "Unverified"
        }
    }

    private var background: Color {
        switch status {
        case .verified:
            return NotrusPalette.accentSoft
        case .changed:
            return NotrusPalette.rose.opacity(0.18)
        default:
            return NotrusPalette.amber.opacity(0.18)
        }
    }

    private var foreground: Color {
        switch status {
        case .verified:
            return NotrusPalette.ink
        case .changed:
            return NotrusPalette.rose
        default:
            return NotrusPalette.amber
        }
    }
}

struct SecurityEventRow: View {
    let event: ContactSecurityEvent
    let compact: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(event.displayName)
                    .font(.system(size: 14, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Spacer()
                Text(event.requiresAction ? "Review" : "Info")
                    .font(.system(size: 10, weight: .semibold, design: .rounded))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background((event.requiresAction ? NotrusPalette.amber.opacity(0.18) : NotrusPalette.accentSoft), in: Capsule())
                    .foregroundStyle(event.requiresAction ? NotrusPalette.amber : NotrusPalette.ink)
            }

            Text(event.message)
                .font(compact ? .caption : .callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

struct ThreadEmptyState: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("No Conversations", systemImage: "message")
                .font(.title3.weight(.semibold))
            Text("Create the first secure thread from the New Thread action.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
    }
}

struct EmptyDetailPane: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Select a Conversation", systemImage: "bubble.left.and.bubble.right")
                .font(.title3.weight(.semibold))
            Text("Choose a thread from the list to view and send messages.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}

struct ThreadRow: View {
    let thread: ConversationThread

    private var participantsLine: String {
        thread.participants.map(\.displayName).joined(separator: ", ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: thread.supported ? "message.fill" : "exclamationmark.shield")
                    .foregroundStyle(thread.supported ? NotrusPalette.accent : Color.orange)
                Text(verbatim: thread.title)
                    .font(.headline)
                    .lineLimit(1)
                Spacer(minLength: 0)
                ProtocolBadge(label: thread.protocolLabel, supported: thread.supported)
            }

            Text(participantsLine)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .lineLimit(1)

            if let warning = thread.warning {
                Label(warning, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 4)
    }
}

struct ProtocolBadge: View {
    let label: String
    let supported: Bool

    var body: some View {
        Text(label)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(backgroundColor, in: Capsule())
            .foregroundStyle(foregroundColor)
    }

    private var backgroundColor: Color {
        return supported ? NotrusPalette.accentSoft : NotrusPalette.amber.opacity(0.18)
    }

    private var foregroundColor: Color {
        return supported ? NotrusPalette.ink : NotrusPalette.amber
    }
}

private struct MessageDisplayMetadata {
    let deliveryReceiptSummary: String?
    let readReceiptSummary: String?
    let messageInfoText: String

    static func fallback(for message: DecryptedMessage) -> MessageDisplayMetadata {
        MessageDisplayMetadata(
            deliveryReceiptSummary: nil,
            readReceiptSummary: nil,
            messageInfoText: "Sent: \(message.createdAt)"
        )
    }
}

struct ConversationView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let thread: ConversationThread
    @State private var messageSearchText = ""
    @State private var activeSearchMatchIndex = 0
    @State private var lastAutoScrolledMessageID: String?

    private var messageSearchMatches: [String] {
        let query = messageSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            return []
        }
        return thread.messages
            .filter { message in
                message.body.localizedCaseInsensitiveContains(query) ||
                    message.senderName.localizedCaseInsensitiveContains(query) ||
                    message.createdAt.localizedCaseInsensitiveContains(query)
            }
            .map(\.id)
    }

    var body: some View {
        let matches = messageSearchMatches
        let matchSet = Set(matches)
        let activeMatchId = matches[safe: activeSearchMatchIndex]
        let metadataByMessageId = buildMessageMetadataById(
            currentUserId: model.currentIdentity?.id,
            showReadReceipts: model.showReadReceiptsFromOthers
        )

        VStack(alignment: .leading, spacing: 18) {
            ConversationHeader(thread: thread)

            if let warning = thread.warning {
                StatusStrip(text: warning, tone: .warning)
            }

            if model.selectedThreadRequiresReverification {
                StatusStrip(
                    text: "A contact in this conversation changed identity keys. Verify the new safety number in Account Center before sending more content.",
                    tone: .critical
                )
            }

            if model.selectedThreadContainsBlockedContact {
                StatusStrip(
                    text: "A blocked contact is part of this conversation on this Mac. Sending stays disabled until you unblock them.",
                    tone: .warning
                )
            }

            if let call = model.activeCall, call.threadId == thread.id {
                CallControlPanel(call: call)
            }

            ScrollViewReader { scrollProxy in
                VStack(spacing: 10) {
                    ConversationMessageSearchBar(
                        query: $messageSearchText,
                        currentMatch: matches.isEmpty ? 0 : activeSearchMatchIndex + 1,
                        matchCount: matches.count,
                        previous: {
                            moveSearchSelection(delta: -1, using: scrollProxy)
                        },
                        next: {
                            moveSearchSelection(delta: 1, using: scrollProxy)
                        },
                        clear: {
                            messageSearchText = ""
                            activeSearchMatchIndex = 0
                            scrollToLatestMessage(using: scrollProxy, animated: true)
                        }
                    )

                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 12) {
                            ForEach(thread.messages) { message in
                                let metadata = metadataByMessageId[message.id] ?? .fallback(for: message)
                                MessageBubble(
                                    message: message,
                                    isCurrentUser: message.senderId == model.currentIdentity?.id,
                                    deliveryReceiptSummary: metadata.deliveryReceiptSummary,
                                    readReceiptSummary: metadata.readReceiptSummary,
                                    messageInfoText: metadata.messageInfoText,
                                    searchQuery: messageSearchText,
                                    searchMatchActive: activeMatchId == message.id,
                                    searchMatchVisible: matchSet.contains(message.id),
                                    hapticsEnabled: model.hapticFeedbackEnabled,
                                    saveAttachment: { reference in
                                        NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
                                        Task {
                                            await model.saveAttachment(reference, in: thread)
                                        }
                                    },
                                    deleteMessage: {
                                        model.deleteMessageLocally(threadId: thread.id, messageId: message.id)
                                    },
                                    deleteMessageForEveryone: {
                                        Task {
                                            await model.deleteMessageForEveryone(threadId: thread.id, messageId: message.id)
                                        }
                                    },
                                    editMessage: { updatedText in
                                        Task {
                                            await model.editMessage(threadId: thread.id, messageId: message.id, newBody: updatedText)
                                        }
                                    }
                                )
                                .id(message.id)
                            }
                            Color.clear
                                .frame(height: 1)
                                .id(bottomAnchorId)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .onAppear {
                    lastAutoScrolledMessageID = thread.messages.last?.id
                    scrollToLatestMessage(using: scrollProxy, animated: false)
                }
                .onChange(of: thread.id) { _ in
                    messageSearchText = ""
                    activeSearchMatchIndex = 0
                    lastAutoScrolledMessageID = thread.messages.last?.id
                    scrollToLatestMessage(using: scrollProxy, animated: false)
                }
                .onChange(of: thread.messages.last?.id) { latestId in
                    guard latestId != lastAutoScrolledMessageID else {
                        return
                    }
                    lastAutoScrolledMessageID = latestId
                    if messageSearchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                       thread.messages.last?.senderId == model.currentIdentity?.id {
                        scrollToLatestMessage(using: scrollProxy, animated: true)
                    }
                }
                .onChange(of: messageSearchText) { _ in
                    activeSearchMatchIndex = 0
                    scrollToActiveSearchMatch(using: scrollProxy)
                }
            }

            ComposerBar(
                text: $model.draftText,
                pendingAttachments: model.pendingAttachments,
                isBusy: model.isBusy,
                canSend: model.canSendMessage,
                supported: thread.supported,
                chooseAttachments: {
                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                    Task {
                        await model.chooseAttachments()
                    }
                },
                removeAttachment: { attachmentId in
                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                    model.removePendingAttachment(attachmentId)
                }
            ) {
                NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
                Task {
                    await model.sendMessage()
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func scrollToLatestMessage(using proxy: ScrollViewProxy, animated: Bool) {
        guard !thread.messages.isEmpty else {
            return
        }
        Task { @MainActor in
            await Task.yield()
            let shouldAnimate = animated && !reduceMotion
            if shouldAnimate {
                withAnimation(.easeOut(duration: 0.22)) {
                    proxy.scrollTo(bottomAnchorId, anchor: .bottom)
                }
            } else {
                proxy.scrollTo(bottomAnchorId, anchor: .bottom)
            }
        }
    }

    private func buildMessageMetadataById(
        currentUserId: String?,
        showReadReceipts: Bool
    ) -> [String: MessageDisplayMetadata] {
        let orderedMessageIds = thread.rawThread.messages.map(\.id)
        let indexByMessageId = Dictionary(uniqueKeysWithValues: orderedMessageIds.enumerated().map { ($0.element, $0.offset) })
        let recipients = thread.participants
            .filter { $0.id != currentUserId }
            .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
        let deliveryByUserId = latestDeliveryReceiptIndexes(indexByMessageId: indexByMessageId)
        let readByUserId = latestReadReceiptIndexes(indexByMessageId: indexByMessageId)

        return thread.messages.reduce(into: [String: MessageDisplayMetadata]()) { partial, message in
            let messageIndex = indexByMessageId[message.id] ?? -1
            guard message.senderId == currentUserId else {
                var lines = ["Sent: \(message.createdAt)"]
                lines.append("Delivered: stored on this Mac after sync")
                lines.append(showReadReceipts ? "Read: local to this Mac" : "Read: hidden on this Mac")
                if message.status != "ok" {
                    lines.append("State: \(message.status)")
                }
                partial[message.id] = MessageDisplayMetadata(
                    deliveryReceiptSummary: nil,
                    readReceiptSummary: nil,
                    messageInfoText: lines.joined(separator: "\n")
                )
                return
            }

            let deliveredRecipients = recipients.filter { recipient in
                (deliveryByUserId[recipient.id]?.index ?? -1) >= messageIndex
            }
            let readRecipients = recipients.filter { recipient in
                (readByUserId[recipient.id]?.index ?? -1) >= messageIndex
            }
            let deliverySummary = deliveredRecipients.isEmpty ? nil :
                deliveredRecipients.count == 1 ? "Delivered to \(deliveredRecipients[0].displayName)" : "Delivered to \(deliveredRecipients.count) people"
            let readSummary = readRecipients.isEmpty ? nil :
                readRecipients.count == 1 ? "Read by \(readRecipients[0].displayName)" : "Read by \(readRecipients.count) people"

            var lines = ["Sent: \(message.createdAt)"]
            lines.append("Delivered to: \(receiptLabels(for: deliveredRecipients, receipts: deliveryByUserId, empty: "None yet"))")
            lines.append(showReadReceipts ? "Read by: \(receiptLabels(for: readRecipients, receipts: readByUserId, empty: "None yet"))" : "Read by: hidden on this Mac")
            let deliveredIds = Set(deliveredRecipients.map(\.id))
            let missingNames = recipients
                .filter { !deliveredIds.contains($0.id) }
                .map(\.displayName)
            lines.append("Not delivered yet: \(missingNames.isEmpty ? "None" : missingNames.joined(separator: ", "))")
            lines.append("Failed: None reported")
            if message.status != "ok" {
                lines.append("State: \(message.status)")
            }

            partial[message.id] = MessageDisplayMetadata(
                deliveryReceiptSummary: deliverySummary,
                readReceiptSummary: showReadReceipts ? readSummary : nil,
                messageInfoText: lines.joined(separator: "\n")
            )
        }
    }

    private func latestDeliveryReceiptIndexes(
        indexByMessageId: [String: Int]
    ) -> [String: (index: Int, timestamp: String)] {
        (thread.rawThread.deliveryReceipts ?? []).reduce(into: [String: (index: Int, timestamp: String)]()) { partial, receipt in
            let index = indexByMessageId[receipt.lastDeliveredMessageId] ?? -1
            guard index >= (partial[receipt.userId]?.index ?? -1) else {
                return
            }
            partial[receipt.userId] = (index, receipt.deliveredAt)
        }
    }

    private func latestReadReceiptIndexes(
        indexByMessageId: [String: Int]
    ) -> [String: (index: Int, timestamp: String)] {
        (thread.rawThread.readReceipts ?? []).reduce(into: [String: (index: Int, timestamp: String)]()) { partial, receipt in
            let index = indexByMessageId[receipt.lastReadMessageId] ?? -1
            guard index >= (partial[receipt.userId]?.index ?? -1) else {
                return
            }
            partial[receipt.userId] = (index, receipt.readAt)
        }
    }

    private func receiptLabels(
        for recipients: [RelayUser],
        receipts: [String: (index: Int, timestamp: String)],
        empty: String
    ) -> String {
        let labels = recipients.compactMap { recipient in
            receipts[recipient.id].map { "\(recipient.displayName) - \($0.timestamp)" }
        }
        return labels.isEmpty ? empty : labels.joined(separator: ", ")
    }

    private var bottomAnchorId: String {
        "conversation-bottom-\(thread.id)"
    }

    private func moveSearchSelection(delta: Int, using proxy: ScrollViewProxy) {
        guard !messageSearchMatches.isEmpty else {
            return
        }
        let next = activeSearchMatchIndex + delta
        if next < 0 {
            activeSearchMatchIndex = messageSearchMatches.count - 1
        } else if next >= messageSearchMatches.count {
            activeSearchMatchIndex = 0
        } else {
            activeSearchMatchIndex = next
        }
        scrollToActiveSearchMatch(using: proxy)
    }

    private func scrollToActiveSearchMatch(using proxy: ScrollViewProxy) {
        guard let messageId = messageSearchMatches[safe: activeSearchMatchIndex] else {
            return
        }
        let action = {
            proxy.scrollTo(messageId, anchor: .center)
        }
        if reduceMotion {
            action()
        } else {
            withAnimation(.easeInOut(duration: 0.22)) {
                action()
            }
        }
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}

struct ConversationMessageSearchBar: View {
    @Binding var query: String
    let currentMatch: Int
    let matchCount: Int
    let previous: () -> Void
    let next: () -> Void
    let clear: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "text.magnifyingglass")
                .foregroundStyle(.secondary)
            TextField("Search messages in this chat", text: $query)
                .textFieldStyle(.plain)
            if !query.isEmpty {
                Button {
                    clear()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .help("Clear message search")
            }
            Divider()
                .frame(height: 18)
            Text(statusText)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(minWidth: 86, alignment: .trailing)
            Button {
                previous()
            } label: {
                Image(systemName: "chevron.up")
            }
            .buttonStyle(.plain)
            .disabled(matchCount == 0)
            .help("Previous match")
            Button {
                next()
            } label: {
                Image(systemName: "chevron.down")
            }
            .buttonStyle(.plain)
            .disabled(matchCount == 0)
            .help("Next match")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color.secondary.opacity(0.12), lineWidth: 1)
        )
    }

    private var statusText: String {
        if query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Local only"
        }
        if matchCount == 0 {
            return "No matches"
        }
        return "\(currentMatch) of \(matchCount)"
    }
}

struct ConversationHeader: View {
    @EnvironmentObject private var model: AppModel
    let thread: ConversationThread
    @State private var conversationInfoPresented = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                titleBlock
                Spacer(minLength: 8)
                Button {
                    conversationInfoPresented = true
                } label: {
                    Image(systemName: "info.circle")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("Conversation info")
                .popover(isPresented: $conversationInfoPresented) {
                    ConversationInfoPanel(thread: thread)
                        .environmentObject(model)
                }
                Button {
                    NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
                    Task {
                        await model.startVoiceCall(thread: thread)
                    }
                } label: {
                    Image(systemName: "phone")
                        .foregroundStyle(callAvailable ? NotrusPalette.accent : .secondary)
                }
                .buttonStyle(.plain)
                .help(callAvailable ? "Start encrypted voice call" : "Voice call unavailable")
                .disabled(!callAvailable || model.isBusy)
                Button {
                    NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
                    Task {
                        if model.isThreadArchived(thread.id) {
                            await model.restoreConversation(thread.id)
                        } else {
                            await model.archiveConversation(thread.id)
                        }
                    }
                } label: {
                    Image(systemName: model.isThreadArchived(thread.id) ? "tray.and.arrow.up" : "archivebox")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help(model.isThreadArchived(thread.id) ? "Restore conversation" : "Archive conversation")
                .disabled(model.isBusy)
                Button {
                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                    model.toggleConversationMuted(thread.id)
                } label: {
                    Image(systemName: model.isThreadMuted(thread.id) ? "bell.slash.fill" : "bell")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help(model.isThreadMuted(thread.id) ? "Unmute notifications" : "Mute notifications")
                .disabled(model.isBusy)
                Button {
                    NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
                    Task {
                        await model.resetConversationSession(thread.id)
                    }
                } label: {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("Reset secure session and publish fresh pre-key bundle")
                .disabled(model.isBusy)
                Button {
                    NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
                    Task {
                        await model.deleteConversationLocally(thread.id)
                    }
                } label: {
                    Image(systemName: "trash")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("Delete local conversation")
                .disabled(model.isBusy)
            }

            HStack(spacing: 8) {
                headerChips
            }
        }
        .padding(.bottom, 4)
    }

    private var callAvailable: Bool {
        model.callsEnabled &&
        model.relayHealthStatus?.calls?.signalingEnabled == true &&
        model.relayHealthStatus?.calls?.voiceEnabled == true &&
        thread.rawThread.participantIds.count == 2 &&
        model.activeCall == nil
    }

    private var titleBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(thread.title)
                .font(.title3.weight(.semibold))
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            Text(thread.participants.map(\.displayName).joined(separator: ", "))
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    @ViewBuilder
    private var headerChips: some View {
        MetadataChip(label: "\(thread.participants.count) people")
        MetadataChip(label: thread.messages.isEmpty ? "Empty" : "\(thread.messages.count) msgs")
        MetadataChip(label: thread.supported ? "Decrypt on" : "Metadata only")
        if let remoteParticipant = thread.participants.first(where: { $0.id != model.currentIdentity?.id }) {
            TrustBadge(status: model.contactTrust(for: remoteParticipant.id)?.status)
            if model.isContactBlocked(remoteParticipant.id) {
                MetadataChip(label: "Blocked")
            }
        }
    }
}

struct DetailLine: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value)
                .multilineTextAlignment(.trailing)
        }
    }
}

struct ConversationInfoPanel: View {
    @EnvironmentObject private var model: AppModel
    let thread: ConversationThread

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Conversation Info")
                .font(.headline)
            VStack(alignment: .leading, spacing: 8) {
                DetailLine(label: "Protocol", value: thread.protocolLabel)
                DetailLine(label: "Transport", value: thread.rawThread.protocolField ?? "unknown")
                DetailLine(label: "Participants", value: "\(thread.participants.count)")
                DetailLine(label: "Local access", value: thread.supported ? "Can decrypt and send" : "Read only")
                DetailLine(label: "Notifications", value: model.isThreadMuted(thread.id) ? "Muted" : "Enabled")
            }
            .font(.callout)
        }
        .padding(18)
        .frame(width: 320, alignment: .leading)
    }
}

struct CallControlPanel: View {
    @EnvironmentObject private var model: AppModel
    let call: ActiveCallState

    private var terminal: Bool {
        call.phase == .ended || call.phase == .failed || call.phase == .timedOut || call.phase == .permissionDenied
    }

    private var permissionBlocked: Bool {
        call.phase == .permissionDenied
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "phone.circle.fill")
                    .font(.system(size: 34, weight: .semibold))
                    .foregroundStyle(NotrusPalette.accent)

                VStack(alignment: .leading, spacing: 3) {
                    Text(callPhaseLabel(call))
                        .font(.system(size: 15, weight: .semibold, design: .rounded))
                    Text(call.remoteName)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    CallDurationLabel(call: call)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                MetadataChip(label: call.direction == .incoming ? "Incoming" : "Outgoing")
            }

            Text("\(call.routingStatus) \(call.mediaStatus)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 10) {
                if call.phase == .incoming {
                    Button {
                        NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
                        Task { await model.acceptActiveCall() }
                    } label: {
                        Label("Answer", systemImage: "phone.fill")
                    }
                    .buttonStyle(.borderedProminent)

                    Button(role: .destructive) {
                        NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
                        Task { await model.declineActiveCall() }
                    } label: {
                        Label("Decline", systemImage: "phone.down.fill")
                    }
                    .buttonStyle(.bordered)
                } else if permissionBlocked {
                    Button {
                        model.openMicrophonePrivacySettings()
                    } label: {
                        Label("Open Microphone Settings", systemImage: "gear")
                    }
                    .buttonStyle(.borderedProminent)

                    Button {
                        model.dismissActiveCall()
                    } label: {
                        Label("Close", systemImage: "xmark")
                    }
                    .buttonStyle(.bordered)
                } else if terminal {
                    Button {
                        NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                        model.dismissActiveCall()
                    } label: {
                        Label("Dismiss", systemImage: "xmark")
                    }
                    .buttonStyle(.bordered)
                } else {
                    Button {
                        NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                        model.toggleActiveCallMuted()
                    } label: {
                        Label(call.muted ? "Muted" : "Mute", systemImage: call.muted ? "mic.slash.fill" : "mic.fill")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                        model.toggleActiveCallSpeaker()
                    } label: {
                        Label(call.speakerEnabled ? "Speaker On" : "Speaker", systemImage: "speaker.wave.2.fill")
                    }
                    .buttonStyle(.bordered)

                    Button(role: .destructive) {
                        NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
                        Task { await model.endActiveCall() }
                    } label: {
                        Label("End", systemImage: "phone.down.fill")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(16)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
    }

    private func callPhaseLabel(_ call: ActiveCallState) -> String {
        switch call.phase {
        case .requestingPermission: return "Microphone permission required"
        case .permissionDenied: return "Microphone permission required"
        case .incoming: return "Incoming encrypted voice call"
        case .calling: return "Starting encrypted voice call"
        case .ringing: return "Ringing"
        case .signalingReady: return "Connected"
        case .ended: return "Call ended"
        case .failed: return "Call failed"
        case .timedOut: return "Call timed out"
        }
    }
}

struct MacCallHistoryRow: Identifiable {
    let id: String
    let thread: ConversationThread
    let signal: RelayCallSignal
    let remoteName: String
    let title: String
    let subtitle: String
    let failed: Bool
}

struct MacCallsView: View {
    @EnvironmentObject private var model: AppModel

    private var rows: [MacCallHistoryRow] {
        callHistoryRows()
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Calls")
                            .font(.largeTitle.weight(.bold))
                        Text("Voice call signaling, missed calls, and recent call activity.")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        model.accountCenterPresented = true
                    } label: {
                        Label("Call Settings", systemImage: "gear")
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                }

                if let call = model.activeCall {
                    CallControlPanel(call: call)
                }

                if rows.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("No call history yet")
                            .font(.title3.weight(.semibold))
                        Text("Recent incoming, outgoing, missed, failed, and ended calls will appear here after call signaling is synced.")
                            .foregroundStyle(.secondary)
                    }
                    .padding(18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                } else {
                    VStack(spacing: 12) {
                        ForEach(rows) { row in
                            MacCallHistoryListRow(row: row)
                        }
                    }
                }
            }
            .frame(maxWidth: 760, alignment: .leading)
            .padding(.bottom, 28)
        }
    }

    private func callHistoryRows() -> [MacCallHistoryRow] {
        var latestByCallId: [String: (thread: ConversationThread, signal: RelayCallSignal)] = [:]
        for thread in model.threads + model.archivedThreads {
            for signal in thread.rawThread.callSignals ?? [] {
                if latestByCallId[signal.callId]?.signal.createdAt ?? "" < signal.createdAt {
                    latestByCallId[signal.callId] = (thread, signal)
                }
            }
        }
        return latestByCallId.values.map { item in
            let incoming = item.signal.senderId != model.currentIdentity?.id
            let remote = item.thread.participants.first { participant in
                incoming ? participant.id == item.signal.senderId : participant.id != model.currentIdentity?.id
            }
            let remoteName = remote.map { $0.displayName.isEmpty ? $0.username : $0.displayName } ?? item.thread.title
            return MacCallHistoryRow(
                id: "\(item.thread.id)-\(item.signal.callId)",
                thread: item.thread,
                signal: item.signal,
                remoteName: remoteName,
                title: callHistoryTitle(kind: item.signal.kind, incoming: incoming),
                subtitle: relativeDate(item.signal.createdAt),
                failed: ["call-error", "call-timeout", "call-missed"].contains(item.signal.kind)
            )
        }
        .sorted { $0.signal.createdAt > $1.signal.createdAt }
    }

    private func callHistoryTitle(kind: String, incoming: Bool) -> String {
        switch kind {
        case "call-offer": return incoming ? "Incoming voice call" : "Outgoing voice call"
        case "call-answer", "call-accepted": return "Connected call"
        case "call-rejected": return incoming ? "Declined call" : "Call declined"
        case "call-busy": return "Busy"
        case "call-timeout", "call-missed": return incoming ? "Missed call" : "Unanswered call"
        case "call-ended": return "Ended call"
        case "call-error": return "Failed call"
        default: return kind.replacingOccurrences(of: "-", with: " ").capitalized
        }
    }
}

struct MacCallHistoryListRow: View {
    @EnvironmentObject private var model: AppModel
    let row: MacCallHistoryRow

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: row.failed ? "phone.down.fill" : "phone.fill")
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(row.failed ? Color.red : NotrusPalette.accent)
                .frame(width: 28, height: 28)

            VStack(alignment: .leading, spacing: 3) {
                Text(row.remoteName)
                    .font(.system(size: 15, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                Text(row.title)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Text(row.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                model.selectedThreadID = row.thread.id
            } label: {
                Label("Open Chat", systemImage: "message")
            }
            .buttonStyle(SecondaryActionButtonStyle())

            Button {
                Task {
                    await model.startVoiceCall(thread: row.thread)
                }
            } label: {
                Label("Call", systemImage: "phone")
            }
            .buttonStyle(PrimaryActionButtonStyle())
            .disabled(model.activeCall != nil || row.thread.rawThread.participantIds.count != 2)
        }
        .padding(16)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
    }
}

struct MacFullScreenCallView: View {
    @EnvironmentObject private var model: AppModel
    let call: ActiveCallState
    let minimize: () -> Void

    private var terminal: Bool {
        call.phase == .ended || call.phase == .failed || call.phase == .timedOut
    }

    private var permissionBlocked: Bool {
        call.phase == .permissionDenied || call.phase == .requestingPermission
    }

    var body: some View {
        ZStack(alignment: .topTrailing) {
            Rectangle()
                .fill(NotrusPalette.canvas)
                .ignoresSafeArea()

            HStack(spacing: 10) {
                Button {
                    minimize()
                } label: {
                    Label("Minimize", systemImage: "chevron.down")
                }
                .buttonStyle(.bordered)

                Button {
                    if terminal || call.phase == .permissionDenied {
                        model.dismissActiveCall()
                    } else {
                        minimize()
                    }
                } label: {
                    Label(terminal || call.phase == .permissionDenied ? "Close" : "Back", systemImage: "xmark")
                }
                .buttonStyle(.bordered)
            }
            .padding(22)

            VStack(spacing: 18) {
                Image(systemName: permissionBlocked ? "mic.slash.circle.fill" : "phone.circle.fill")
                    .font(.system(size: 96, weight: .semibold))
                    .foregroundStyle(permissionBlocked || call.phase == .failed ? .red : NotrusPalette.accent)

                Text(call.remoteName)
                    .font(.system(size: 34, weight: .semibold, design: .rounded))
                    .multilineTextAlignment(.center)
                    .lineLimit(2)

                Text(callPhaseLabel(call))
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                CallDurationLabel(call: call)
                    .font(.system(size: 28, weight: .semibold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)

                Text("\(call.routingStatus) \(call.mediaStatus)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 620)

                HStack(spacing: 8) {
                    MetadataChip(label: call.direction == .incoming ? "Incoming" : "Outgoing")
                    MetadataChip(label: "Authenticated signaling")
                    MetadataChip(label: call.speakerEnabled ? "Speaker" : "Default output")
                    MetadataChip(label: call.muted ? "Muted" : "Mic ready")
                }

                controls
                    .padding(.top, 8)
            }
            .frame(maxWidth: 760)
            .padding(36)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private var controls: some View {
        if call.phase == .incoming {
            HStack(spacing: 14) {
                Button {
                    NotrusHapticFeedback.perform(.generic, enabled: model.hapticFeedbackEnabled)
                    Task { await model.acceptActiveCall() }
                } label: {
                    Label("Answer", systemImage: "phone.fill")
                        .frame(minWidth: 120)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button(role: .destructive) {
                    NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
                    Task { await model.declineActiveCall() }
                } label: {
                    Label("Decline", systemImage: "phone.down.fill")
                        .frame(minWidth: 120)
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
        } else if permissionBlocked {
            VStack(spacing: 10) {
                Button {
                    model.openMicrophonePrivacySettings()
                } label: {
                    Label("Open Microphone Settings", systemImage: "gear")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button {
                    model.dismissActiveCall()
                } label: {
                    Label("Close call", systemImage: "xmark")
                }
                .buttonStyle(.bordered)
            }
        } else if terminal {
            Button {
                model.dismissActiveCall()
            } label: {
                Label("Dismiss", systemImage: "xmark")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        } else {
            HStack(spacing: 16) {
                Button {
                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                    model.toggleActiveCallMuted()
                } label: {
                    Label(call.muted ? "Unmute" : "Mute", systemImage: call.muted ? "mic.slash.fill" : "mic.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)

                Button {
                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                    model.toggleActiveCallSpeaker()
                } label: {
                    Label(call.speakerEnabled ? "Speaker On" : "Speaker", systemImage: "speaker.wave.2.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)

                Button(role: .destructive) {
                    NotrusHapticFeedback.perform(.levelChange, enabled: model.hapticFeedbackEnabled)
                    Task { await model.endActiveCall() }
                } label: {
                    Label("End", systemImage: "phone.down.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
        }
    }

    private func callPhaseLabel(_ call: ActiveCallState) -> String {
        switch call.phase {
        case .requestingPermission: return "Requesting microphone permission"
        case .permissionDenied: return "Microphone permission required"
        case .incoming: return "Incoming encrypted voice call"
        case .calling: return "Starting encrypted voice call"
        case .ringing: return "Ringing"
        case .signalingReady: return "Connected"
        case .ended: return "Call ended"
        case .failed: return "Call failed"
        case .timedOut: return "Call timed out"
        }
    }
}

struct MacCompactCallPill: View {
    @EnvironmentObject private var model: AppModel
    let call: ActiveCallState
    let expand: () -> Void

    private var terminal: Bool {
        call.phase == .ended || call.phase == .failed || call.phase == .timedOut || call.phase == .permissionDenied
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: iconName)
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(NotrusPalette.accent)
                .frame(width: 26, height: 26)

            VStack(alignment: .leading, spacing: 2) {
                Text(call.remoteName)
                    .font(.system(size: 13, weight: .semibold, design: .rounded))
                    .lineLimit(1)
                Text(statusLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                CallDurationLabel(call: call)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 10)

            Button {
                expand()
            } label: {
                Image(systemName: "arrow.up.left.and.arrow.down.right")
                    .accessibilityLabel("Open call")
            }
            .buttonStyle(.borderless)

            Button(role: terminal ? nil : .destructive) {
                if terminal {
                    model.dismissActiveCall()
                } else {
                    Task { await model.endActiveCall() }
                }
            } label: {
                Image(systemName: terminal ? "xmark" : "phone.down.fill")
                    .accessibilityLabel(terminal ? "Dismiss call" : "End call")
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: 420)
        .background(.regularMaterial, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(NotrusPalette.panelStrong.opacity(0.7), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.14), radius: 18, x: 0, y: 8)
    }

    private var iconName: String {
        switch call.phase {
        case .permissionDenied:
            return "mic.slash.fill"
        case .ended, .failed, .timedOut:
            return "phone.down.fill"
        default:
            return "phone.fill"
        }
    }

    private var statusLabel: String {
        switch call.phase {
        case .requestingPermission: return "Requesting microphone access"
        case .permissionDenied: return "Microphone permission required"
        case .incoming: return "Incoming voice call"
        case .calling: return "Calling"
        case .ringing: return "Ringing"
        case .signalingReady: return "Connected"
        case .ended: return "Ended"
        case .failed: return "Failed"
        case .timedOut: return "Timed out"
        }
    }
}

struct CallDurationLabel: View {
    let call: ActiveCallState

    var body: some View {
        TimelineView(.periodic(from: Date(), by: 1)) { context in
            if let label = callDurationLabel(call, now: context.date) {
                Text(label)
                    .monospacedDigit()
            }
        }
    }
}

private func callDurationLabel(_ call: ActiveCallState, now: Date) -> String? {
    guard call.phase == .signalingReady,
          let connectedAt = call.connectedAt,
          let connectedDate = parseNotrusDate(connectedAt)
    else {
        return nil
    }
    let elapsed = max(0, Int(now.timeIntervalSince(connectedDate)))
    let hours = elapsed / 3_600
    let minutes = (elapsed % 3_600) / 60
    let seconds = elapsed % 60
    if hours > 0 {
        return String(format: "%d:%02d:%02d", hours, minutes, seconds)
    }
    return String(format: "%d:%02d", minutes, seconds)
}

private func parseNotrusDate(_ value: String) -> Date? {
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = fractional.date(from: value) {
        return date
    }
    let standard = ISO8601DateFormatter()
    standard.formatOptions = [.withInternetDateTime]
    return standard.date(from: value)
}

struct MetadataChip: View {
    let label: String

    var body: some View {
        Text(label)
            .font(.caption)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Color.secondary.opacity(0.12), in: Capsule())
            .foregroundStyle(.secondary)
    }
}

struct MessageBubble: View {
    let message: DecryptedMessage
    let isCurrentUser: Bool
    let deliveryReceiptSummary: String?
    let readReceiptSummary: String?
    let messageInfoText: String
    let searchQuery: String
    let searchMatchActive: Bool
    let searchMatchVisible: Bool
    let hapticsEnabled: Bool
    let saveAttachment: (SecureAttachmentReference) -> Void
    let deleteMessage: () -> Void
    let deleteMessageForEveryone: () -> Void
    let editMessage: (String) -> Void
    @State private var messageInfoPresented = false
    @State private var editPresented = false
    @State private var editText = ""

    var body: some View {
        HStack {
            if isCurrentUser {
                Spacer(minLength: 170)
            }

            VStack(alignment: .leading, spacing: 8) {
                if searchMatchActive {
                    Label("Selected search match", systemImage: "scope")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(NotrusPalette.accent)
                } else if searchMatchVisible {
                    Label("Search match", systemImage: "magnifyingglass")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }

                HStack {
                    Text(message.senderName)
                        .font(.subheadline.weight(.semibold))
                    Spacer(minLength: 10)
                    Text(shortTimestamp(message.createdAt))
                        .font(.caption)
                        .opacity(0.72)
                }

                Text(message.body)
                    .font(.body)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)

                if let editedAt = message.editedAt, message.status != "deleted-everyone" {
                    Text("Edited \(shortTimestamp(editedAt))")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                }

                if !message.attachments.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(message.attachments) { attachment in
                            Button {
                                saveAttachment(attachment)
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: "paperclip.circle.fill")
                                        .font(.system(size: 18, weight: .semibold))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(attachment.fileName)
                                            .font(.subheadline.weight(.semibold))
                                            .lineLimit(1)
                                        Text("\(attachment.mediaType) • \(formattedByteCount(attachment.byteLength))")
                                            .font(.caption)
                                            .opacity(0.75)
                                            .lineLimit(1)
                                    }
                                    Spacer(minLength: 8)
                                    Text("Save")
                                        .font(.caption.weight(.semibold))
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 10)
                                .background(
                                    Color.white.opacity(isCurrentUser ? 0.10 : 0.55),
                                    in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.top, 2)
                }

                if let readReceiptSummary {
                    Text(readReceiptSummary)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                } else if let deliveryReceiptSummary {
                    Text(deliveryReceiptSummary)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                }
            }
            .foregroundStyle(bubbleForeground)
            .padding(13)
            .background(bubbleBackground, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder(searchBorderColor, lineWidth: searchMatchVisible ? 2 : 1)
            )
            .frame(maxWidth: 680, alignment: .leading)
            .contextMenu {
                Button("Message Info") {
                    NotrusHapticFeedback.perform(.alignment, enabled: hapticsEnabled)
                    messageInfoPresented = true
                }
                if isCurrentUser && message.status != "deleted-everyone" {
                    Button("Edit Message") {
                        NotrusHapticFeedback.perform(.generic, enabled: hapticsEnabled)
                        editText = message.body
                        editPresented = true
                    }
                    Button("Delete For Everyone", role: .destructive) {
                        NotrusHapticFeedback.perform(.levelChange, enabled: hapticsEnabled)
                        deleteMessageForEveryone()
                    }
                }
                Button("Delete Locally", role: .destructive) {
                    NotrusHapticFeedback.perform(.levelChange, enabled: hapticsEnabled)
                    deleteMessage()
                }
            }
            .popover(isPresented: $messageInfoPresented) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Message info")
                        .font(.headline)
                    Text(messageInfoText)
                        .font(.callout)
                        .textSelection(.enabled)
                    Button("Close") {
                        messageInfoPresented = false
                    }
                    .keyboardShortcut(.defaultAction)
                }
                .padding(16)
                .frame(width: 320, alignment: .leading)
            }
            .popover(isPresented: $editPresented) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Edit message")
                        .font(.headline)
                    TextEditor(text: $editText)
                        .frame(width: 360, height: 120)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(Color.secondary.opacity(0.25), lineWidth: 1)
                        )
                    HStack {
                        Spacer()
                        Button("Cancel") {
                            editPresented = false
                        }
                        Button("Save") {
                            let trimmed = editText.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !trimmed.isEmpty else {
                                return
                            }
                            editPresented = false
                            NotrusHapticFeedback.perform(.generic, enabled: hapticsEnabled)
                            editMessage(trimmed)
                        }
                        .keyboardShortcut(.defaultAction)
                    }
                }
                .padding(16)
            }

            if !isCurrentUser {
                Spacer(minLength: 170)
            }
        }
    }

    private var bubbleForeground: Color {
        .primary
    }

    private var bubbleBackground: Color {
        if message.status != "ok" {
            return NotrusPalette.amber.opacity(0.22)
        }
        return isCurrentUser ? NotrusPalette.accentSoft.opacity(0.72) : NotrusPalette.panelStrong.opacity(0.92)
    }

    private var searchBorderColor: Color {
        if searchMatchActive {
            return NotrusPalette.accent.opacity(0.85)
        }
        if searchMatchVisible {
            return NotrusPalette.accent.opacity(0.32)
        }
        return Color.white.opacity(0.06)
    }
}

struct ComposerBar: View {
    @Binding var text: String
    let pendingAttachments: [LocalAttachmentDraft]
    let isBusy: Bool
    let canSend: Bool
    let supported: Bool
    let chooseAttachments: () -> Void
    let removeAttachment: (String) -> Void
    let send: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !pendingAttachments.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 10) {
                        ForEach(pendingAttachments) { attachment in
                            HStack(spacing: 8) {
                                Image(systemName: "paperclip")
                                    .foregroundStyle(NotrusPalette.accent)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(attachment.fileName)
                                        .font(.system(size: 12, weight: .semibold, design: .rounded))
                                        .lineLimit(1)
                                    Text(formattedByteCount(attachment.byteLength))
                                        .font(.system(size: 10, weight: .medium, design: .rounded))
                                        .foregroundStyle(.secondary)
                                }
                                Button {
                                    removeAttachment(attachment.id)
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .background(NotrusPalette.canvas.opacity(0.92), in: Capsule())
                        }
                    }
                    .padding(.vertical, 2)
                }
            }

            HStack(alignment: .bottom, spacing: 12) {
                Button {
                    chooseAttachments()
                } label: {
                    Image(systemName: "paperclip")
                        .font(.system(size: 17, weight: .semibold))
                        .frame(width: 34, height: 34)
                        .background(NotrusPalette.panelStrong.opacity(0.9), in: Circle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(supported && !isBusy ? NotrusPalette.ink : .secondary)
                .disabled(!supported || isBusy)

                TextField(
                    supported ? "Message" : "Unsupported protocol in native Mac client",
                    text: $text,
                    axis: .vertical
                )
                .lineLimit(1...5)
                .textFieldStyle(.plain)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(NotrusPalette.panelStrong.opacity(0.94), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                .disabled(!supported || isBusy)

                Button {
                    send()
                } label: {
                    Image(systemName: isBusy ? "hourglass" : "paperplane.fill")
                        .frame(width: 34, height: 34)
                }
                .buttonStyle(.borderedProminent)
                .clipShape(Circle())
                .disabled(!canSend || isBusy)
                .keyboardShortcut(.return, modifiers: .command)
            }
        }
        .padding(.top, 4)
    }
}

struct StatusStrip: View {
    enum Tone {
        case neutral
        case warning
        case critical
    }

    let text: String
    let tone: Tone

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: symbolName)
            Text(text)
                .font(.system(size: 13, weight: .medium, design: .rounded))
                .lineLimit(3)
        }
        .foregroundStyle(foreground)
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(background, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private var foreground: Color {
        switch tone {
        case .neutral:
            return NotrusPalette.ink
        case .warning:
            return NotrusPalette.amber
        case .critical:
            return NotrusPalette.rose
        }
    }

    private var background: Color {
        switch tone {
        case .neutral:
            return NotrusPalette.accentSoft.opacity(0.8)
        case .warning:
            return NotrusPalette.amber.opacity(0.18)
        case .critical:
            return NotrusPalette.rose.opacity(0.16)
        }
    }

    private var symbolName: String {
        switch tone {
        case .neutral:
            return "info.circle.fill"
        case .warning:
            return "exclamationmark.triangle.fill"
        case .critical:
            return "xmark.octagon.fill"
        }
    }
}

struct TransparencyCard: View {
    let transparency: TransparencyVerificationResult
    let onResetTrust: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Transparency")
                    .font(.system(size: 16, weight: .bold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                Spacer()
                Text(transparency.chainValid ? "Verified" : "Check")
                    .font(.system(size: 11, weight: .semibold, design: .rounded))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(
                        transparency.chainValid ? NotrusPalette.accentSoft : NotrusPalette.amber.opacity(0.18),
                        in: Capsule()
                    )
                    .foregroundStyle(transparency.chainValid ? NotrusPalette.ink : NotrusPalette.amber)
            }

            Text(
                transparency.chainValid
                    ? "The relay identity history and this Mac's pinned head are consistent."
                    : (transparency.warnings.first ?? "Transparency verification requires attention.")
            )
            .font(.callout)
            .foregroundStyle(.secondary)

            HStack(spacing: 10) {
                MiniStat(label: "Entries", value: "\(transparency.entries.count)")
                MiniStat(label: "Witnesses", value: "\(transparency.witnesses.count)")
            }

            if let head = transparency.head {
                MetadataChip(label: "Head \(String(head.prefix(16)))...")
            }

            if let pinned = transparency.pinnedHead {
                MetadataChip(label: "Pinned \(String(pinned.prefix(16)))...")
            }

            if !transparency.witnesses.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(transparency.witnesses) { witness in
                        WitnessRow(witness: witness)
                    }
                }
            }

            if let onResetTrust, !transparency.chainValid {
                Button("Reset Transparency Trust") {
                    onResetTrust()
                }
                .buttonStyle(.borderedProminent)
                .tint(NotrusPalette.amber)
            }
        }
        .padding(16)
        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
    }
}

struct WitnessRow: View {
    let witness: WitnessObservation

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(witness.origin)
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                    .foregroundStyle(NotrusPalette.ink)
                    .lineLimit(1)
                Text(witness.head.map { "Head \(String($0.prefix(12)))..." } ?? "No head observed yet")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            Text(witness.status.capitalized)
                .font(.system(size: 11, weight: .semibold, design: .rounded))
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(witnessStatusColor.opacity(0.14), in: Capsule())
                .foregroundStyle(witnessStatusColor)
        }
    }

    private var witnessStatusColor: Color {
        switch witness.status {
        case "current":
            return NotrusPalette.accent
        case "lagging":
            return NotrusPalette.amber
        case "conflict":
            return NotrusPalette.rose
        default:
            return .secondary
        }
    }
}

struct ComposeThreadSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ZStack {
            AppBackdrop()

            GlassPanel(padding: 24) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        Text("Create Native Thread")
                            .font(.system(size: 28, weight: .bold, design: .rounded))
                            .foregroundStyle(NotrusPalette.ink)
                        Text("Pick one or more relay contacts. Notrus will create the right local state for the selected protocol and keep decrypted session state on this device.")
                            .foregroundStyle(.secondary)

                        LabeledField(label: "Optional local title") {
                            TextField("Stored only on this Mac", text: $model.composeTitle)
                                .textFieldStyle(.roundedBorder)
                        }

                        Text("Participants")
                            .font(.system(size: 14, weight: .semibold, design: .rounded))
                            .foregroundStyle(.secondary)

                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 12) {
                                searchField
                                searchButton
                            }
                            VStack(spacing: 12) {
                                searchField
                                searchButton
                            }
                        }

                        Text(
                            model.currentUser?.directoryCode.map { "Your invite code is \($0). Notrus sync stays scoped to your existing contacts and threads; use username or invite-code lookup when you want to discover a new contact." }
                                ?? "Notrus sync now stays scoped to your existing contacts and threads. Use username or invite-code lookup when you want to discover a new contact."
                        )
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        VStack(alignment: .leading, spacing: 8) {
                            Text(model.composeProtocolPreview)
                                .font(.system(size: 17, weight: .bold, design: .rounded))
                                .foregroundStyle(NotrusPalette.ink)
                            Text(model.composeProtocolNote)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            if let warning = model.composeSelectionWarning {
                                Text(warning)
                                    .font(.caption)
                                    .foregroundStyle(NotrusPalette.amber)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))

                        VStack(spacing: 10) {
                            ForEach(model.composeCandidates) { contact in
                                ContactSelectionRow(
                                    contact: contact,
                                    isSelected: model.composeSelection.contains(contact.id),
                                    trust: model.contactTrust(for: contact.id)
                                ) { enabled in
                                    if enabled {
                                        model.composeSelection.insert(contact.id)
                                    } else {
                                        model.composeSelection.remove(contact.id)
                                    }
                                }
                            }
                        }

                        HStack {
                            Button("Cancel") {
                                dismiss()
                            }
                            .buttonStyle(SecondaryActionButtonStyle())

                            Spacer()

                            Button(model.isBusy ? "Creating..." : "Create Thread") {
                                Task {
                                    await model.createThread()
                                    if model.errorMessage == nil {
                                        dismiss()
                                    }
                                }
                            }
                            .buttonStyle(PrimaryActionButtonStyle())
                            .disabled(model.isBusy || !model.canCreateComposedThread)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
        .frame(minWidth: 620, idealWidth: 880, minHeight: 640)
        .padding(20)
    }

    private var searchField: some View {
        TextField("Lookup by invite code or username", text: $model.directorySearchQuery)
            .textFieldStyle(.roundedBorder)
            .onSubmit {
                Task {
                    await model.searchDirectory()
                }
            }
    }

    private var searchButton: some View {
        Button("Search") {
            Task {
                await model.searchDirectory()
            }
        }
        .buttonStyle(SecondaryActionButtonStyle())
        .disabled(model.directorySearchQuery.trimmingCharacters(in: .whitespacesAndNewlines).count < 3 || model.isBusy)
    }
}

private struct AdaptiveFieldRow<Leading: View, Trailing: View>: View {
    @ViewBuilder let leading: Leading
    @ViewBuilder let trailing: Trailing

    init(@ViewBuilder leading: () -> Leading, @ViewBuilder trailing: () -> Trailing) {
        self.leading = leading()
        self.trailing = trailing()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 14) {
                leading
                trailing
            }
            VStack(spacing: 14) {
                leading
                trailing
            }
        }
    }
}

struct ContactSelectionRow: View {
    let contact: RelayUser
    let isSelected: Bool
    let trust: ContactTrustRecord?
    let toggle: (Bool) -> Void

    var body: some View {
        Toggle(
            isOn: Binding(
                get: { isSelected },
                set: toggle
            )
        ) {
            VStack(alignment: .leading, spacing: 4) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(contact.displayName)
                            .font(.system(size: 15, weight: .semibold, design: .rounded))
                            .foregroundStyle(NotrusPalette.ink)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        contactBadges
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text(contact.displayName)
                            .font(.system(size: 15, weight: .semibold, design: .rounded))
                            .foregroundStyle(NotrusPalette.ink)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                        contactBadges
                    }
                }
                Text("@\(contact.username)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                Text(
                    trust?.blockedAt != nil
                        ? "This contact is blocked on this Mac and will not appear in the new-thread composer until you unblock them."
                        : trust?.status == .changed
                        ? "This contact changed identity keys and must be reviewed before you trust the new key."
                        : "Review the safety number in Account Center before trusting this contact for high-risk content."
                )
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .toggleStyle(.checkbox)
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(isSelected ? NotrusPalette.accentSoft.opacity(0.9) : NotrusPalette.panelStrong)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(isSelected ? NotrusPalette.accent.opacity(0.4) : NotrusPalette.hairline, lineWidth: 1)
        )
    }

    @ViewBuilder
    private var contactBadges: some View {
        HStack(spacing: 6) {
            TrustBadge(status: trust?.status)
            if contact.mlsKeyPackage == nil {
                MetadataChip(label: "Direct only")
            }
        }
    }
}

struct AccountCenterSheet: View {
    private enum AccountCenterSection: String, CaseIterable, Identifiable {
        case general
        case security
        case devices
        case relay
        case privacy
        case calls
        case recovery
        case advanced
        case about

        var id: String { rawValue }

        var title: String {
            switch self {
            case .general: return "General"
            case .security: return "Security"
            case .devices: return "Devices"
            case .relay: return "Relay"
            case .privacy: return "Privacy"
            case .calls: return "Calls"
            case .recovery: return "Recovery"
            case .advanced: return "Advanced"
            case .about: return "About"
            }
        }
    }

    private enum RecoveryImportMode {
        case accountRecovery
        case chatBackup
    }

    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @AppStorage("NotrusMac.appearanceMode") private var appearanceModeRaw = AppAppearanceMode.system.rawValue
    @AppStorage("NotrusMac.lockOnBackground") private var lockOnBackground = true
    @State private var exportArchiveSecret = ""
    @State private var importArchiveSecret = ""
    @State private var chatBackupSecret = ""
    @State private var chatBackupImportSecret = ""
    @State private var preparedExport: PreparedRecoveryArchiveExport?
    @State private var preparedChatBackupExport: PreparedChatBackupExport?
    @State private var exportPickerPresented = false
    @State private var importPickerPresented = false
    @State private var recoveryImportMode: RecoveryImportMode = .accountRecovery
    @State private var selectedSection: AccountCenterSection = .general

    var body: some View {
        GeometryReader { proxy in
            let availableWidth = max(proxy.size.width - 32, 0)
            let availableHeight = max(proxy.size.height - 32, 0)
            let panelWidth = min(max(availableWidth, 540), 980)
            let panelHeight = min(max(availableHeight, 440), 840)

            ZStack {
                AppBackdrop()

                GlassPanel(padding: 26) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Account Center")
                                    .font(.largeTitle.weight(.bold))
                                Text("Manage local profiles, switch test identities, and move portable accounts with encrypted recovery archives.")
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Close") {
                                dismiss()
                            }
                            .buttonStyle(SecondaryActionButtonStyle())
                        }

                        LazyVGrid(
                            columns: [GridItem(.adaptive(minimum: 104), spacing: 8, alignment: .leading)],
                            alignment: .leading,
                            spacing: 8
                        ) {
                            ForEach(AccountCenterSection.allCases) { section in
                                Button {
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    selectedSection = section
                                } label: {
                                    Text(section.title)
                                        .font(.system(size: 13, weight: selectedSection == section ? .semibold : .medium, design: .rounded))
                                        .lineLimit(1)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 7)
                                        .padding(.horizontal, 10)
                                        .background(
                                            selectedSection == section ? NotrusPalette.accent.opacity(0.16) : NotrusPalette.panelStrong.opacity(0.55),
                                            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                                        )
                                        .foregroundStyle(selectedSection == section ? NotrusPalette.accent : NotrusPalette.ink)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        if selectedSection == .general {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Appearance")
                                .font(.title3.weight(.semibold))

                            Text("Choose whether Notrus follows the system appearance or stays in a dedicated light or dark presentation.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            Picker("Appearance", selection: $appearanceModeRaw) {
                                ForEach(AppAppearanceMode.allCases) { mode in
                                    Text(mode.title).tag(mode.rawValue)
                                }
                            }
                            .pickerStyle(.segmented)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .privacy || selectedSection == .general {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Privacy Mode")
                                .font(.title3.weight(.semibold))

                            Text("When enabled, Notrus adds short random delays before routine relay sync, directory lookup, thread creation, and message delivery. This weakens timing correlation at the cost of responsiveness.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            Toggle(isOn: Binding(
                                get: { model.privacyModeEnabled },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.privacyModeEnabled = enabled
                                    model.persistPrivacyMode()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Reduce timing correlation")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text(model.privacyModeEnabled ? "Adds a small randomized delay to routine network actions, usually about 0.1 to 0.9 seconds depending on the action." : "Uses the fastest routine relay behavior.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Toggle(isOn: Binding(
                                get: { model.sendReadReceiptsToOthers },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.sendReadReceiptsToOthers = enabled
                                    model.persistReadReceiptsPreference()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Send read confirmations")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text("When enabled, contacts can see when this Mac has opened their latest message in a conversation.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Toggle(isOn: Binding(
                                get: { model.showReadReceiptsFromOthers },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.showReadReceiptsFromOthers = enabled
                                    model.persistReadReceiptsPreference()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Show read confirmations")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text("When off, Notrus hides read status and exact read times that other devices send to this Mac.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Toggle(isOn: Binding(
                                get: { model.hapticFeedbackEnabled },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.hapticFeedbackEnabled = enabled
                                    model.persistHapticFeedbackPreference()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Haptic feedback")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text(model.hapticFeedbackEnabled ? "Uses subtle trackpad feedback for sends, actions, deletes, and important warnings when this Mac supports it." : "Keeps visual confirmations but disables in-app haptic feedback.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Toggle(isOn: Binding(
                                get: { model.macNotificationsEnabled },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.macNotificationsEnabled = enabled
                                    model.persistMacNotificationPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Mac notifications")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text("Shows local macOS notifications after this Mac syncs and decrypts new messages. Hidden content is the default.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Picker("Notification content", selection: Binding(
                                get: { model.macNotificationContentVisibility },
                                set: { visibility in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.macNotificationContentVisibility = visibility
                                    model.persistMacNotificationPreferences()
                                }
                            )) {
                                ForEach(MacNotificationContentVisibility.allCases) { visibility in
                                    Text(visibility.title).tag(visibility)
                                }
                            }
                            .pickerStyle(.segmented)
                            .disabled(!model.macNotificationsEnabled)

                            Toggle(isOn: Binding(
                                get: { model.macNotificationGroupPreviewEnabled },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.macNotificationGroupPreviewEnabled = enabled
                                    model.persistMacNotificationPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Allow group message previews")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text("When off, group notifications stay generic even if full preview is selected.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)
                            .disabled(!model.macNotificationsEnabled)

                            Toggle("Lock vault when app moves to background", isOn: $lockOnBackground)
                                .toggleStyle(.switch)
                                .font(.subheadline)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .calls {
                        VStack(alignment: .leading, spacing: 14) {
                            let callsHealth = model.relayHealthStatus?.calls
                            let voiceAvailable = callsHealth?.voiceEnabled == true
                            let signalingAvailable = callsHealth?.signalingEnabled == true
                            let turnReady = callsHealth?.turnConfigured == true

                            Text("Calls")
                                .font(.title3.weight(.semibold))
                            Text("Signed call signaling is available now; native voice media reports its status inside each call.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            HStack(spacing: 10) {
                                MetadataChip(label: signalingAvailable ? "Signaling ready" : "No signaling")
                                MetadataChip(label: voiceAvailable ? "Voice ready" : "Voice pending")
                                MetadataChip(label: turnReady ? "TURN ready" : "No TURN")
                            }

                            inventoryRow(label: "Signaling protocol", value: callsHealth?.signalingProtocolVersion ?? "Unavailable", trailing: nil)
                            inventoryRow(label: "Voice media", value: voiceAvailable ? "Enabled by relay" : "Not enabled", trailing: nil)
                            inventoryRow(label: "Video media", value: callsHealth?.videoEnabled == true ? "Enabled by relay" : "Later", trailing: nil)
                            inventoryRow(label: "STUN/TURN", value: "\(callsHealth?.stunConfigured == true ? "STUN" : "No STUN") / \(turnReady ? "TURN" : "No TURN")", trailing: callsHealth?.turnCredentialMode)
                            inventoryRow(label: "Microphone", value: model.microphonePermissionStatus.capitalized, trailing: nil)

                            if model.microphonePermissionStatus == "denied" {
                                Button {
                                    model.openMicrophonePrivacySettings()
                                } label: {
                                    Label("Open System Settings", systemImage: "gear")
                                }
                                .buttonStyle(SecondaryActionButtonStyle())
                            }

                            Divider()

                            Toggle(isOn: Binding(
                                get: { model.callsEnabled },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.callsEnabled = enabled
                                    model.persistCallPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Enable voice calls")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text(voiceAvailable ? "Allows signed encrypted call offers, answer, decline, and hang-up state on this Mac." : "Waiting for the selected relay to advertise voice call support.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)
                            .disabled(!voiceAvailable)

                            Toggle(isOn: Binding(
                                get: { model.callsContactsOnly },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.callsContactsOnly = enabled
                                    model.persistCallPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Contacts only")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text("Reject incoming call attempts from identities outside your contact list.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Toggle(isOn: Binding(
                                get: { model.callsVerifiedOnly },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.callsVerifiedOnly = enabled
                                    model.persistCallPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Verified contacts only")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text("Keep calls limited to contacts whose identity safety state you have verified.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)

                            Toggle(isOn: Binding(
                                get: { model.callsForceTurnInPrivacyMode },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.callsForceTurnInPrivacyMode = enabled
                                    model.persistCallPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Force TURN in privacy mode")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text(turnReady ? "Privacy mode will prefer relay-routed encrypted media instead of direct peer candidates." : "Configure TURN on the relay before privacy-mode call routing can be enforced.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)
                            .disabled(!turnReady)

                            Toggle(isOn: Binding(
                                get: { model.callRingtoneEnabled },
                                set: { enabled in
                                    NotrusHapticFeedback.perform(.alignment, enabled: model.hapticFeedbackEnabled)
                                    model.callRingtoneEnabled = enabled
                                    model.persistCallPreferences()
                                }
                            )) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("Call ringtone")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)
                                    Text(model.callRingtoneEnabled ? "Incoming calls use a louder ring cue. Outgoing calls use a quiet ringback beep." : "Call signaling remains visual only on this Mac.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .toggleStyle(.switch)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .devices || selectedSection == .advanced {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Stored on This Mac")
                                .font(.title3.weight(.semibold))

                            Text("Inspect the local vault backend, current device key state, and every profile stored on this Mac before creating or importing another account.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            Text("This view is local-only. Relay totals shown in health status are network-wide and can be much larger than what is stored on this Mac.")
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            HStack(spacing: 10) {
                                MetadataChip(label: model.localDeviceInventory.vaultStorageMode)
                                MetadataChip(label: model.localDeviceInventory.vaultKeyPresent ? "Vault key present" : "Vault key missing")
                                MetadataChip(label: "\(model.localDeviceInventory.profileCount) profiles")
                            }

                            if let appInstanceId = model.localDeviceInventory.appInstanceId {
                                inventoryRow(label: "App instance", value: appInstanceId, trailing: nil)
                            }

                            if let deviceId = model.localDeviceInventory.deviceId {
                                inventoryRow(
                                    label: "Device ID",
                                    value: deviceId,
                                    trailing: model.localDeviceInventory.deviceKeyStorageMode
                                )
                            }

                            inventoryRow(
                                label: "Metadata store",
                                value: model.localDeviceInventory.metadataDirectoryLabel,
                                trailing: model.localDeviceInventory.vaultStorageMode
                            )

                            if model.localDeviceInventory.profiles.isEmpty {
                                Text("No local profiles are currently stored on this Mac.")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(model.localDeviceInventory.profiles, id: \.id) { profile in
                                    VStack(alignment: .leading, spacing: 8) {
                                        Text(profile.displayName)
                                            .font(.system(size: 15, weight: .semibold, design: .rounded))
                                            .foregroundStyle(NotrusPalette.ink)
                                        Text("@\(profile.username)")
                                            .font(.callout)
                                            .foregroundStyle(.secondary)
                                        HStack(spacing: 8) {
                                            StorageBadge(storageMode: profile.storageMode)
                                            if let directoryCode = profile.directoryCode {
                                                MetadataChip(label: "Invite \(directoryCode)")
                                            }
                                        }
                                        Text(profile.id)
                                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                                            .foregroundStyle(NotrusPalette.muted)
                                            .textSelection(.enabled)
                                        Text(profile.fingerprint)
                                            .font(.system(size: 11, weight: .regular, design: .monospaced))
                                            .foregroundStyle(NotrusPalette.muted)
                                            .textSelection(.enabled)
                                    }
                                    .padding(14)
                                    .background(NotrusPalette.panelStrong.opacity(0.75), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                                }
                            }
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .advanced {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Profiles on This Mac")
                                .font(.title3.weight(.semibold))

                            ForEach(model.localProfiles, id: \.id) { profile in
                                ViewThatFits(in: .horizontal) {
                                    HStack(alignment: .center, spacing: 14) {
                                        profileIdentitySummary(profile)
                                        Spacer()
                                        profileTrailingActions(profile)
                                    }

                                    VStack(alignment: .leading, spacing: 12) {
                                        profileIdentitySummary(profile)
                                        profileTrailingActions(profile)
                                    }
                                }
                                .padding(16)
                                .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                            }

                            if model.currentIdentity != nil {
                                HStack(spacing: 12) {
                                    Button("Rotate Active Identity Keys") {
                                        Task {
                                            await model.rotateCurrentIdentityKeys()
                                        }
                                    }
                                    .buttonStyle(SecondaryActionButtonStyle())

                                    Button("Delete Active Profile", role: .destructive) {
                                        Task {
                                            await model.deleteCurrentIdentity()
                                            if !model.hasProfiles {
                                                dismiss()
                                            }
                                        }
                                    }
                                    .buttonStyle(SecondaryActionButtonStyle())
                                }
                            }
                        }
                        }

                        if selectedSection == .about {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("About Notrus")
                                .font(.title3.weight(.semibold))
                            Text("Notrus is an independent, self-hostable encrypted messenger project. It is not affiliated with Apple, Android, Signal, MLS, Cloudflare, or any third-party protocol or platform provider.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 8) {
                                aboutRow(label: "Version", value: NotrusBuildInfo.version)
                                aboutRow(label: "Build", value: NotrusBuildInfo.buildNumber)
                                aboutRow(label: "Build counter", value: NotrusBuildInfo.buildCounter)
                                aboutRow(label: "Build ID", value: NotrusBuildInfo.buildID)
                            }
                            Link(destination: NotrusBuildInfo.githubURL) {
                                Label("Open GitHub repository", systemImage: "arrow.up.right.square")
                            }
                            .buttonStyle(SecondaryActionButtonStyle())
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .security {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Device Integrity")
                                .font(.title3.weight(.semibold))

                            if let integrity = model.integrityReport {
                                HStack(spacing: 10) {
                                    MetadataChip(label: "Risk \(integrity.riskLevel.capitalized)")
                                    MetadataChip(label: "Code \(integrity.codeSignatureStatus)")
                                    MetadataChip(label: "DeviceCheck \(integrity.deviceCheckStatus)")
                                }

                                if let directoryCode = model.currentUser?.directoryCode {
                                    Text("Invite code: \(directoryCode)")
                                        .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(NotrusPalette.accent)
                                }

                                Text("macOS does not support App Attest for native Mac apps, so Notrus uses local code-signature validation plus DeviceCheck token availability as a coarse risk signal. This does not replace end-to-end cryptography.")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)

                                if let note = integrity.note, !note.isEmpty {
                                    Text(note)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            } else {
                                Text("Collecting local code-signature and DeviceCheck status for this app instance.")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .devices {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Linked Devices")
                                .font(.title3.weight(.semibold))

                            Text("Each linked device keeps its own device-management key. Add and revoke events are visible here and stay separate from conversation membership.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            if model.linkedDevices.isEmpty {
                                Text("No linked devices are registered for this account yet.")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                            } else {
                                VStack(spacing: 12) {
                                    ForEach(model.linkedDevices, id: \.id) { device in
                                        HStack(alignment: .top, spacing: 12) {
                                            VStack(alignment: .leading, spacing: 4) {
                                                HStack(spacing: 8) {
                                                    Text(device.label)
                                                        .font(.system(size: 15, weight: .semibold, design: .rounded))
                                                        .foregroundStyle(NotrusPalette.ink)
                                                    if device.current {
                                                        MetadataChip(label: "This Mac")
                                                    }
                                                    if device.revokedAt != nil {
                                                        MetadataChip(label: "Revoked")
                                                    }
                                                }
                                                Text("\(device.platform) · \(device.id)")
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                                    .textSelection(.enabled)
                                                Text("Risk \(device.riskLevel.capitalized) · Updated \(relativeDate(device.updatedAt))")
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }

                                            Spacer()
                                            if !device.current && device.revokedAt == nil {
                                                Button("Revoke", role: .destructive) {
                                                    Task {
                                                        await model.revokeLinkedDevice(device.id)
                                                    }
                                                }
                                                .buttonStyle(SecondaryActionButtonStyle())
                                                .disabled(model.isBusy)
                                            }
                                        }
                                        .padding(14)
                                        .background(NotrusPalette.panelStrong.opacity(0.75), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                                    }
                                }
                            }

                            if !model.linkedDeviceEvents.isEmpty {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text("Device Events")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(NotrusPalette.ink)

                                    ForEach(model.linkedDeviceEvents.prefix(6), id: \.id) { event in
                                        Text(deviceEventSummary(event))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .relay {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Relay")
                                .font(.title3.weight(.semibold))

                            Text("Connection, discovery, transparency, and routing status for the relay this Mac is using.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            AdaptiveFieldRow {
                                LabeledField(label: "Relay URL") {
                                    TextField("https://relay.example.com", text: $model.relayOrigin)
                                        .textFieldStyle(.roundedBorder)
                                        .onChange(of: model.relayOrigin) { _ in
                                            model.persistRelayOrigin()
                                        }
                                }
                            } trailing: {
                                LabeledField(label: "Witness origins") {
                                    TextField("Comma-separated witness origins", text: $model.witnessOriginsText, axis: .vertical)
                                        .lineLimit(1...2)
                                        .textFieldStyle(.roundedBorder)
                                        .onChange(of: model.witnessOriginsText) { _ in
                                            model.persistWitnessOrigins()
                                        }
                                }
                            }

                            HStack(spacing: 10) {
                                MetadataChip(label: TransportSecurityPolicy.isLocalDevelopmentOrigin(model.relayOrigin) ? "Local dev HTTP" : "HTTPS required")
                                if model.privacyModeEnabled {
                                    MetadataChip(label: "Privacy mode")
                                }
                                MetadataChip(label: model.protocolProgramSummary.label)
                            }

                            inventoryRow(label: "Relay origin", value: model.relayOrigin, trailing: nil)
                            inventoryRow(label: "Live sync", value: model.liveSyncStatus, trailing: model.lastSuccessfulSyncAt.map { "Last sync \($0)" })
                            inventoryRow(label: "Discovery", value: model.relayHealthStatus?.directoryDiscoveryMode?.replacingOccurrences(of: "-", with: " ") ?? "Pending sync", trailing: nil)
                            inventoryRow(label: "Protocol policy", value: model.relayHealthStatus?.protocolPolicy?.note ?? model.protocolProgramSummary.note, trailing: model.protocolProgramSummary.mode.rawValue)
                            inventoryRow(label: "Transparency entries", value: "\(model.relayHealthStatus?.transparency?.entryCount ?? model.transparency.entries.count)", trailing: model.relayHealthStatus?.transparency?.signer?.keyId)
                            inventoryRow(label: "Relay totals", value: "\(model.relayHealthStatus?.users ?? model.users.count) users · \(model.relayHealthStatus?.threads ?? model.threads.count) threads", trailing: nil)
                            inventoryRow(label: "Abuse controls", value: model.relayHealthStatus?.abuseControls?.powRequiredForRemoteUntrustedClients == true ? "Proof-of-work for remote untrusted clients" : "Standard rate limits", trailing: model.relayHealthStatus?.abuseControls?.powDifficultyBits.map { "\($0) bits" })

                            Text("Routine traffic uses session tokens plus mailbox handles/capabilities where supported. The relay tab is separate from linked-device management so relay health and device trust do not get mixed together.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .advanced {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Create Another Profile")
                                .font(.title3.weight(.semibold))

                            AdaptiveFieldRow {
                                LabeledField(label: "Display name") {
                                    TextField("Display name", text: $model.onboardingDisplayName)
                                        .textFieldStyle(.roundedBorder)
                                }
                            } trailing: {
                                LabeledField(label: "Username") {
                                    TextField("username", text: $model.onboardingUsername)
                                        .textFieldStyle(.roundedBorder)
                                }
                            }

                            Button(model.isBusy ? "Creating..." : "Create Device-Protected Profile") {
                                Task {
                                    await model.createIdentity()
                                }
                            }
                            .buttonStyle(PrimaryActionButtonStyle())
                            .disabled(model.isBusy)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .security {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Contact Verification")
                                .font(.title3.weight(.semibold))

                            Text("First contact stays unverified on this Mac. If a contact key changes, Notrus will surface a security event and stop treating the new key as trusted until you review it.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            if model.visibleContactRecords.isEmpty {
                                Text("No contacts have been observed on this Mac yet.")
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                            } else {
                                VStack(spacing: 12) {
                                    ForEach(model.visibleContactRecords) { record in
                                        VStack(alignment: .leading, spacing: 10) {
                                            ViewThatFits(in: .horizontal) {
                                                HStack(alignment: .top, spacing: 12) {
                                                    contactRecordHeader(record)
                                                    Spacer()
                                                    contactRecordActions(record)
                                                }

                                                VStack(alignment: .leading, spacing: 12) {
                                                    contactRecordHeader(record)
                                                    contactRecordActions(record)
                                                }
                                            }

                                            VStack(alignment: .leading, spacing: 6) {
                                                Text("Safety number")
                                                    .font(.system(size: 12, weight: .semibold, design: .rounded))
                                                    .foregroundStyle(.secondary)
                                                Text(model.safetyNumber(for: record.userId) ?? record.observedFingerprint)
                                                    .font(.system(.footnote, design: .monospaced))
                                                    .textSelection(.enabled)
                                                    .foregroundStyle(NotrusPalette.ink)
                                            }
                                        }
                                        .padding(16)
                                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                                    }
                                }
                            }

                            if !model.activeSecurityEvents.isEmpty {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text("Security Events")
                                        .font(.system(size: 14, weight: .semibold, design: .rounded))
                                        .foregroundStyle(.secondary)
                                    ForEach(model.activeSecurityEvents) { event in
                                        VStack(alignment: .leading, spacing: 10) {
                                            SecurityEventRow(event: event, compact: false)
                                            if event.requiresAction == false {
                                                Button("Dismiss") {
                                                    model.dismissSecurityEvent(event.id)
                                                }
                                                .buttonStyle(SecondaryActionButtonStyle())
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }

                        if selectedSection == .recovery {
                        VStack(alignment: .leading, spacing: 14) {
                            Text("Account Recovery")
                                .font(.title3.weight(.semibold))

                            Text("Recover account restores the account identity and future messaging continuity. It does not restore readable old chat history; use chat backup for that.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            LabeledField(label: "Export secret") {
                                SecureField("At least 8 characters", text: $exportArchiveSecret)
                                    .textFieldStyle(.roundedBorder)
                            }

                            Button("Export Active Profile") {
                                Task {
                                    guard let prepared = await model.prepareCurrentAccountExport(secret: exportArchiveSecret) else {
                                        return
                                    }
                                    preparedExport = prepared
                                    preparedChatBackupExport = nil
                                    exportPickerPresented = true
                                }
                            }
                            .buttonStyle(PrimaryActionButtonStyle())
                            .disabled(model.currentIdentity == nil || model.isBusy)

                            Divider()

                            LabeledField(label: "Import secret") {
                                SecureField("Secret used when the archive was created", text: $importArchiveSecret)
                                    .textFieldStyle(.roundedBorder)
                            }

                            Button("Import Recovery Archive") {
                                guard importArchiveSecret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8 else {
                                    model.errorMessage = "Use the recovery archive secret before choosing a file."
                                    return
                                }
                                recoveryImportMode = .accountRecovery
                                importPickerPresented = true
                            }
                            .buttonStyle(SecondaryActionButtonStyle())
                            .disabled(model.isBusy)

                            Text("Recovery archives contain account identity/recovery material only. Treat them as sensitive, but do not expect past messages to reappear from this import alone.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))

                        VStack(alignment: .leading, spacing: 14) {
                            Text("Encrypted Chat Backup")
                                .font(.title3.weight(.semibold))

                            Text("Restore chat backup brings back local message history, cached decrypted messages, group/session state, and attachment references for the active account.")
                                .font(.callout)
                                .foregroundStyle(.secondary)

                            StatusStrip(
                                text: "Chat backups contain message history. Use a separate strong secret and store the file more carefully than an account recovery archive.",
                                tone: .warning
                            )

                            LabeledField(label: "Backup secret") {
                                SecureField("Separate backup secret", text: $chatBackupSecret)
                                    .textFieldStyle(.roundedBorder)
                            }

                            Button("Export Chat Backup") {
                                Task {
                                    guard let prepared = await model.prepareCurrentChatBackupExport(secret: chatBackupSecret) else {
                                        return
                                    }
                                    preparedChatBackupExport = prepared
                                    preparedExport = nil
                                    exportPickerPresented = true
                                }
                            }
                            .buttonStyle(PrimaryActionButtonStyle())
                            .disabled(model.currentIdentity == nil || model.isBusy)

                            Divider()

                            LabeledField(label: "Restore secret") {
                                SecureField("Secret used for the chat backup", text: $chatBackupImportSecret)
                                    .textFieldStyle(.roundedBorder)
                            }

                            Button("Restore Chat Backup") {
                                guard chatBackupImportSecret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8 else {
                                    model.errorMessage = "Use the chat-backup secret before choosing a file."
                                    return
                                }
                                recoveryImportMode = .chatBackup
                                importPickerPresented = true
                            }
                            .buttonStyle(SecondaryActionButtonStyle())
                            .disabled(model.currentIdentity == nil || model.isBusy)

                            Text("Restore requires the matching account to already exist locally. It will not replace identity/device trust.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(18)
                        .background(NotrusPalette.panelStrong, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                        }
                    }
                }
            }
                .frame(width: panelWidth, height: panelHeight)
                .padding(16)
            }
        }
        .frame(minWidth: 620, idealWidth: 880, minHeight: 520, idealHeight: 720)
        .onAppear {
            model.refreshMicrophonePermissionStatus()
        }
        .fileExporter(
            isPresented: $exportPickerPresented,
            document: preparedExport?.document ?? preparedChatBackupExport?.document,
            contentType: .json,
            defaultFilename: preparedExport?.defaultFileName ?? preparedChatBackupExport?.defaultFileName
        ) { result in
            if let preparedExport {
                model.completePreparedExport(preparedExport, result: result)
                if case .success = result {
                    exportArchiveSecret = ""
                }
            } else if let preparedChatBackupExport {
                model.completePreparedChatBackupExport(preparedChatBackupExport, result: result)
                if case .success = result {
                    chatBackupSecret = ""
                }
            }
            preparedExport = nil
            preparedChatBackupExport = nil
        }
        .fileImporter(
            isPresented: $importPickerPresented,
            allowedContentTypes: [.json, .data, .text, .item],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else {
                    return
                }
                switch recoveryImportMode {
                case .accountRecovery:
                    let archiveSecret = importArchiveSecret
                    importArchiveSecret = ""
                    Task {
                        await model.importAccount(from: url, secret: archiveSecret)
                    }
                case .chatBackup:
                    let archiveSecret = chatBackupImportSecret
                    chatBackupImportSecret = ""
                    Task {
                        await model.importChatBackup(from: url, secret: archiveSecret)
                    }
                }
            case .failure(let error):
                let nsError = error as NSError
                if nsError.domain != NSCocoaErrorDomain || nsError.code != NSUserCancelledError {
                    model.errorMessage = error.localizedDescription
                }
            }
        }
    }

    @ViewBuilder
    private func profileIdentitySummary(_ profile: LocalIdentity) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(profile.displayName)
                .font(.system(size: 15, weight: .semibold, design: .rounded))
                .foregroundStyle(NotrusPalette.ink)
                .lineLimit(2)
            Text("@\(profile.username)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    @ViewBuilder
    private func aboutRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(.secondary)
            Spacer(minLength: 12)
            Text(value)
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
    }

    private func inventoryRow(label: String, value: String, trailing: String?) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(value)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundStyle(NotrusPalette.ink)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .layoutPriority(1)
                    if let trailing, !trailing.isEmpty {
                        Text(trailing)
                            .font(.caption)
                            .foregroundStyle(NotrusPalette.muted)
                            .lineLimit(2)
                    }
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text(value)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundStyle(NotrusPalette.ink)
                        .lineLimit(3)
                        .truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                    if let trailing, !trailing.isEmpty {
                        Text(trailing)
                            .font(.caption)
                            .foregroundStyle(NotrusPalette.muted)
                            .lineLimit(2)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func profileTrailingActions(_ profile: LocalIdentity) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                StorageBadge(storageMode: profile.storageMode)
                if profile.id == model.currentIdentity?.id {
                    MetadataChip(label: "Active")
                } else {
                    Button("Switch") {
                        Task {
                            await model.switchIdentity(to: profile.id)
                        }
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                    .disabled(model.isBusy)
                }
                Button("Delete", role: .destructive) {
                    Task {
                        await model.deleteIdentity(profile.id)
                    }
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(model.isBusy)
            }
            VStack(alignment: .leading, spacing: 10) {
                StorageBadge(storageMode: profile.storageMode)
                if profile.id == model.currentIdentity?.id {
                    MetadataChip(label: "Active")
                } else {
                    Button("Switch") {
                        Task {
                            await model.switchIdentity(to: profile.id)
                        }
                    }
                    .buttonStyle(SecondaryActionButtonStyle())
                    .disabled(model.isBusy)
                }
                Button("Delete", role: .destructive) {
                    Task {
                        await model.deleteIdentity(profile.id)
                    }
                }
                .buttonStyle(SecondaryActionButtonStyle())
                .disabled(model.isBusy)
            }
        }
    }

    @ViewBuilder
    private func contactRecordHeader(_ record: ContactTrustRecord) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                contactRecordSummary(record)
                TrustBadge(status: record.status)
                if record.blockedAt != nil {
                    MetadataChip(label: "Blocked")
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                contactRecordSummary(record)
                HStack(spacing: 10) {
                    TrustBadge(status: record.status)
                    if record.blockedAt != nil {
                        MetadataChip(label: "Blocked")
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func contactRecordActions(_ record: ContactTrustRecord) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                verifyButton(record)
                reportButton(record)
                blockButton(record)
                deleteContactButton(record)
            }
            VStack(alignment: .leading, spacing: 10) {
                verifyButton(record)
                reportButton(record)
                blockButton(record)
                deleteContactButton(record)
            }
        }
    }

    @ViewBuilder
    private func contactRecordSummary(_ record: ContactTrustRecord) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(record.displayName)
                .font(.system(size: 15, weight: .semibold, design: .rounded))
                .foregroundStyle(NotrusPalette.ink)
                .lineLimit(2)
            Text("@\(record.username)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    private func verifyButton(_ record: ContactTrustRecord) -> some View {
        Button("Verify") {
            Task {
                await model.verifyContact(record.userId)
            }
        }
        .buttonStyle(SecondaryActionButtonStyle())
        .disabled(model.isBusy)
    }

    private func reportButton(_ record: ContactTrustRecord) -> some View {
        Button("Report") {
            Task {
                await model.reportContact(record.userId)
            }
        }
        .buttonStyle(SecondaryActionButtonStyle())
        .disabled(model.isBusy)
    }

    private func blockButton(_ record: ContactTrustRecord) -> some View {
        Button(record.blockedAt == nil ? "Block" : "Unblock") {
            if record.blockedAt == nil {
                model.blockContact(record.userId)
            } else {
                model.unblockContact(record.userId)
            }
        }
        .buttonStyle(SecondaryActionButtonStyle())
        .disabled(model.isBusy)
    }

    private func deleteContactButton(_ record: ContactTrustRecord) -> some View {
        Button("Delete", role: .destructive) {
            model.deleteLocalContact(record.userId)
        }
        .buttonStyle(SecondaryActionButtonStyle())
        .disabled(model.isBusy)
    }
}

struct PrimaryActionButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .foregroundStyle(.white)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(configuration.isPressed ? NotrusPalette.accent.opacity(0.72) : NotrusPalette.accent)
            )
    }
}

struct SecondaryActionButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .foregroundStyle(.primary)
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor).opacity(configuration.isPressed ? 0.75 : 1))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(.separator.opacity(0.4), lineWidth: 1)
            )
    }
}

private func shortTimestamp(_ isoString: String) -> String {
    let parser = ISO8601DateFormatter()
    if let date = parser.date(from: isoString) {
        return date.formatted(date: .omitted, time: .shortened)
    }
    return isoString
}

private func relativeDate(_ isoString: String) -> String {
    let parser = ISO8601DateFormatter()
    guard let date = parser.date(from: isoString) else {
        return isoString
    }
    return RelativeDateTimeFormatter().localizedString(for: date, relativeTo: Date())
}

private func deviceEventSummary(_ event: RelayDeviceEvent) -> String {
    let action: String
    switch event.kind {
    case "device-added":
        action = "Linked"
    case "device-revoked":
        action = "Revoked"
    case "account-reset":
        action = "Reset"
    default:
        action = event.kind.capitalized
    }
    let label = event.label ?? event.deviceId
    return "\(action) \(label) \(relativeDate(event.createdAt))."
}

private func formattedByteCount(_ byteCount: Int) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(byteCount), countStyle: .file)
}
