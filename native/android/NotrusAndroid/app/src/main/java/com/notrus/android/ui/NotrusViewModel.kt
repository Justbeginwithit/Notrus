package com.notrus.android.ui

import android.app.Application
import android.app.ActivityManager
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.util.Base64
import com.notrus.android.BuildConfig
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.notrus.android.model.AccountResetRequest
import com.notrus.android.model.ActiveCallState
import com.notrus.android.model.AndroidContactTrustRecord
import com.notrus.android.model.AppUiState
import com.notrus.android.model.AttachmentUploadRequest
import com.notrus.android.model.CachedCallState
import com.notrus.android.model.CachedMessageState
import com.notrus.android.model.CallDirection
import com.notrus.android.model.CallPhase
import com.notrus.android.model.ConversationThread
import com.notrus.android.model.ConversationThreadRecord
import com.notrus.android.model.DecryptedMessage
import com.notrus.android.model.DeviceInventoryAlias
import com.notrus.android.model.DeviceInventoryProfile
import com.notrus.android.model.IdentityCatalog
import com.notrus.android.model.LocalDeviceInventory
import com.notrus.android.model.LocalAttachmentDraft
import com.notrus.android.model.LocalIdentity
import com.notrus.android.model.MessageCachePolicy
import com.notrus.android.model.NotificationContentVisibility
import com.notrus.android.model.NotificationLockscreenVisibility
import com.notrus.android.model.RelayMessage
import com.notrus.android.model.RelayCallSignal
import com.notrus.android.model.RelayIceServerConfig
import com.notrus.android.model.RelayThread
import com.notrus.android.model.RelayUser
import com.notrus.android.model.SecureAttachmentReference
import com.notrus.android.model.SignalStateMergePolicy
import com.notrus.android.model.StoredIdentityRecord
import com.notrus.android.model.TransparencyVerificationResult
import com.notrus.android.model.selectedThread
import com.notrus.android.notifications.NotrusBackgroundSyncWorker
import com.notrus.android.notifications.NotrusCallService
import com.notrus.android.notifications.NotrusNotificationCenter
import com.notrus.android.notifications.NotrusNotificationPrefs
import com.notrus.android.notifications.NotrusNotificationService
import com.notrus.android.protocol.ProtocolCatalog
import com.notrus.android.protocol.StandardsSignalClient
import com.notrus.android.relay.RelayClient
import com.notrus.android.security.AttachmentCrypto
import com.notrus.android.security.BiometricGate
import com.notrus.android.security.DeviceAliasSnapshot
import com.notrus.android.security.DeviceIdentityProvider
import com.notrus.android.security.EncryptedAttachmentChunkFile
import com.notrus.android.security.HardwareAliasSnapshot
import com.notrus.android.security.DeviceRiskSignals
import com.notrus.android.security.RecoveryArchiveManager
import com.notrus.android.security.RecoveryKeyManager
import com.notrus.android.security.StrongBoxIdentityProvider
import com.notrus.android.security.TransparencyVerifier
import com.notrus.android.security.VaultStore
import com.notrus.android.ui.theme.NotrusColorTheme
import com.notrus.android.ui.theme.NotrusThemeMode
import java.io.File
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import kotlin.random.Random

private const val DIRECT_PROTOCOL = "signal-pqxdh-double-ratchet-v1"
private const val GROUP_PROTOCOL = "mls-rfc9420-v1"
private const val MLS_FANOUT_CIPHERSUITE = "MLS-compat-signal-fanout-v1"
private const val MLS_FANOUT_FORMAT = "notrus-mls-signal-fanout-v1"
private const val MAX_PENDING_ATTACHMENT_DRAFTS = 8
private const val NORMAL_MODE_LIVE_SYNC_DEBOUNCE_MS = 85L
private const val PRIVACY_MODE_LIVE_SYNC_DEBOUNCE_MS = 360L
private const val BACKGROUND_SECURITY_REFRESH_INTERVAL_MS = 45_000L
private const val KEY_LOCALLY_CLOSED_CALL_IDS = "locally_closed_call_ids"
private const val CALL_SIGNALING_ONLY_MEDIA_STATUS =
    "Encrypted call signaling is active. Native voice media negotiation is ready."
private val localIpv4LoopbackHost = listOf(127, 0, 0, 1).joinToString(".")
private val androidEmulatorHost = listOf(10, 0, 2, 2).joinToString(".")
private val BOOTSTRAP_LOCAL_RELAY_ORIGINS = setOf(
    "http://$androidEmulatorHost:3000",
    "http://$localIpv4LoopbackHost:3000",
    "http://localhost:3000",
)

private data class MaterializedSyncState(
    val identity: LocalIdentity,
    val threadRecords: Map<String, ConversationThreadRecord>,
    val threads: List<ConversationThread>,
    val archivedThreads: List<ConversationThread>,
)

private data class StandardsMessagePayload(
    val attachments: List<SecureAttachmentReference>,
    val text: String,
)

private data class PreparedAttachmentUploads(
    val backgroundChunks: List<PendingAttachmentChunkUpload> = emptyList(),
    val finalDeliveryCapability: String? = null,
    val finalMailboxHandle: String? = null,
    val references: List<SecureAttachmentReference> = emptyList(),
)

private data class PendingAttachmentChunkUpload(
    val attachmentId: String,
    val chunkFiles: List<EncryptedAttachmentChunkFile>,
    val initialDeliveryCapability: String,
    val initialMailboxHandle: String,
    val tempDirectory: File,
    val threadId: String,
)

private data class MlsFanoutRecipientEnvelope(
    val messageKind: String,
    val toUserId: String,
    val wireMessage: String,
)

private data class MlsFanoutEnvelope(
    val format: String,
    val senderId: String,
    val version: Int,
    val recipients: List<MlsFanoutRecipientEnvelope>,
)

private enum class PrivacyDelayKind {
    Sync,
    Interactive,
    Delivery,
}

private enum class SyncPresentation {
    Interactive,
    Silent,
}

private data class PreparedAndroidArchiveExport(
    val bytes: ByteArray,
    val displayName: String,
    val successMessage: String,
)

private data class PendingCallNotificationAction(
    val action: String,
    val callId: String,
    val threadId: String,
    val identityId: String,
)

class NotrusViewModel(application: Application) : AndroidViewModel(application) {
    var state by mutableStateOf(AppUiState())
        private set

    private val applicationContext = application.applicationContext
    private val vaultStore = VaultStore(applicationContext)
    private val deviceIdentityProvider = DeviceIdentityProvider()
    private val identityProvider = StrongBoxIdentityProvider()
    private var preparedProfileExport: PreparedAndroidArchiveExport? = null
    private var preparedChatBackupExport: PreparedAndroidArchiveExport? = null
    private val settings = applicationContext.getSharedPreferences("notrus_settings", Context.MODE_PRIVATE)
    private val defaultRemoteRelayOrigin = BuildConfig.DEFAULT_RELAY_ORIGIN.trim()
    private val defaultEnhancedVisualsEnabled = !isLowRamDevice(applicationContext)
    private val appInstanceId = settings.getString(NotrusNotificationPrefs.KEY_APP_INSTANCE_ID, null)
        ?: UUID.randomUUID().toString().also {
            settings.edit().putString(NotrusNotificationPrefs.KEY_APP_INSTANCE_ID, it).apply()
        }
    private var lastSensitiveAuthAtMs: Long = 0L
    private var relaySession: com.notrus.android.model.RelaySession? =
        NotrusNotificationPrefs.loadRelaySession(applicationContext)
    private var liveEventsJob: Job? = null
    private var livePollingJob: Job? = null
    private var liveEventsConnected: Boolean = false
    private var liveSyncDebounceJob: Job? = null
    private var liveSyncInFlight: Boolean = false
    private var liveSyncFollowUpThreadId: String? = null
    private var backgroundSecurityRefreshJob: Job? = null
    private var callTimeoutJob: Job? = null
    private var callCueJob: Job? = null
    private var callMediaWatchdogJob: Job? = null
    private var callAudioRouteSettleJob: Job? = null
    private var callMediaEngine: NotrusCallMediaEngine? = null
    private var callMediaStopping = false
    private val audioDiagnostics = AndroidAudioDiagnostics(application)
    private val callAudioDeviceManager = NotrusAudioDeviceManager(applicationContext)
    private val locallyClosedCallIds = settings.getStringSet(KEY_LOCALLY_CLOSED_CALL_IDS, emptySet())
        ?.toMutableSet()
        ?: mutableSetOf()
    private val processedRingRtcSignalIds = mutableSetOf<String>()
    private var lastBackgroundSecurityRefreshAtMs: Long = 0L
    private var appInForeground: Boolean = false
    private var pendingNotificationThreadId: String? = null
    private var pendingCallNotificationAction: PendingCallNotificationAction? = null
    private val lastSentReadReceiptByThread = mutableMapOf<String, String>()
    private val sendMutex = Mutex()

    init {
        val integrity = DeviceRiskSignals.capture(applicationContext)
        val experimentalAudioOverride = settings.getBoolean(KEY_CALLS_EXPERIMENTAL_AUDIO_OVERRIDE, false)
        val diagnosticsPassed = settings.getBoolean(KEY_CALL_AUDIO_DIAGNOSTICS_PASSED, false)
        val audioCompatibility = audioDiagnostics.compatibility(
            experimentalOverride = experimentalAudioOverride,
            diagnosticsPassed = diagnosticsPassed,
        )
        val savedCallsEnabled = settings.getBoolean(KEY_CALLS_ENABLED, false) &&
            !audioCompatibility.status.startsWith("disabled")
        state = state.copy(
            currentDevice = deviceIdentityProvider.descriptor(applicationContext, appInstanceId),
            integrityReport = integrity,
            privacyModeEnabled = settings.getBoolean(KEY_PRIVACY_MODE_ENABLED, false),
            notificationsEnabled = settings.getBoolean(NotrusNotificationPrefs.KEY_NOTIFICATIONS_ENABLED, true),
            notificationRealtimeEnabled = settings.getBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_REALTIME_ENABLED, true),
            notificationContentVisibility = settings.getString(
                NotrusNotificationPrefs.KEY_NOTIFICATION_CONTENT_VISIBILITY,
                NotificationContentVisibility.Hidden.key,
            ) ?: NotificationContentVisibility.Hidden.key,
            notificationLockscreenVisibility = settings.getString(
                NotrusNotificationPrefs.KEY_NOTIFICATION_LOCKSCREEN_VISIBILITY,
                NotificationLockscreenVisibility.Private.key,
            ) ?: NotificationLockscreenVisibility.Private.key,
            notificationGroupPreviewEnabled = settings.getBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_GROUP_PREVIEW_ENABLED, false),
            notificationPrivacyModeOverride = settings.getBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_PRIVACY_MODE_OVERRIDE, false),
            notificationSoundEnabled = settings.getBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_SOUND_ENABLED, true),
            notificationVibrationEnabled = settings.getBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_VIBRATION_ENABLED, true),
            callsEnabled = savedCallsEnabled,
            callsContactsOnly = settings.getBoolean(KEY_CALLS_CONTACTS_ONLY, true),
            callsVerifiedOnly = settings.getBoolean(KEY_CALLS_VERIFIED_ONLY, false),
            callsForceTurnInPrivacyMode = settings.getBoolean(KEY_CALLS_FORCE_TURN_IN_PRIVACY_MODE, true),
            callForegroundPresentation = settings.getString(
                NotrusNotificationPrefs.KEY_CALL_FOREGROUND_PRESENTATION,
                NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN,
            ) ?: NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN,
            callBackgroundPresentation = settings.getString(
                NotrusNotificationPrefs.KEY_CALL_BACKGROUND_PRESENTATION,
                NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN,
            ) ?: NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN,
            callRingtoneEnabled = settings.getBoolean(KEY_CALL_RINGTONE_ENABLED, true),
            callAudioCompatibility = audioCompatibility,
            callAudioDiagnosticsReport = audioDiagnostics.snapshot(audioCompatibility),
            callsExperimentalAudioOverride = experimentalAudioOverride,
            visualEffectsEnabled = settings.getBoolean(KEY_VISUAL_EFFECTS_ENABLED, defaultEnhancedVisualsEnabled),
            hapticFeedbackEnabled = settings.getBoolean(KEY_HAPTIC_FEEDBACK_ENABLED, true),
            colorThemePreset = settings.getString(
                KEY_COLOR_THEME_PRESET,
                NotrusColorTheme.Default.key,
            ) ?: NotrusColorTheme.Default.key,
            themeMode = settings.getString(
                KEY_THEME_MODE,
                NotrusThemeMode.Default.key,
            ) ?: NotrusThemeMode.Default.key,
            sendReadReceiptsToOthers = settings.getBoolean(KEY_SEND_READ_RECEIPTS_TO_OTHERS, true),
            showReadReceiptsFromOthers = settings.getBoolean(KEY_SHOW_READ_RECEIPTS_FROM_OTHERS, true),
            relayOriginInput = bootstrapRelayOrigin(settings.getString(KEY_RELAY_ORIGIN, null)),
            witnessOriginsInput = settings.getString(KEY_WITNESS_ORIGINS, "") ?: "",
        )
        NotrusNotificationCenter.ensureChannels(applicationContext)
        if (state.notificationsEnabled) {
            NotrusBackgroundSyncWorker.schedulePeriodic(applicationContext)
            NotrusBackgroundSyncWorker.scheduleRolling(applicationContext)
            if (state.notificationRealtimeEnabled) {
                NotrusNotificationService.startIfAllowed(applicationContext)
            }
        } else {
            NotrusBackgroundSyncWorker.cancelAll(applicationContext)
            NotrusNotificationService.stop(applicationContext)
        }
        refreshDeviceInventory()
        bootstrap()
    }

    fun updateRelayOrigin(value: String) {
        updateRelaySession(null)
        stopLiveEvents()
        state = state.copy(relayOriginInput = value, errorMessage = null, relayHealth = null)
        settings.edit().putString(KEY_RELAY_ORIGIN, value).apply()
    }

    fun updatePrivacyMode(enabled: Boolean) {
        state = state.copy(privacyModeEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_PRIVACY_MODE_ENABLED, enabled).apply()
    }

    fun updateNotificationsEnabled(enabled: Boolean) {
        state = state.copy(notificationsEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(NotrusNotificationPrefs.KEY_NOTIFICATIONS_ENABLED, enabled).apply()
        if (enabled) {
            NotrusNotificationCenter.ensureChannels(applicationContext)
            NotrusBackgroundSyncWorker.schedulePeriodic(applicationContext)
            NotrusBackgroundSyncWorker.scheduleRolling(applicationContext)
            NotrusBackgroundSyncWorker.enqueueImmediate(applicationContext)
            if (state.notificationRealtimeEnabled) {
                NotrusNotificationService.startIfAllowed(applicationContext)
            }
            startLiveEventsIfPossible()
        } else {
            val currentDeviceId = state.currentDevice?.id
            if (sessionIsUsable() && !currentDeviceId.isNullOrBlank()) {
                viewModelScope.launch {
                    runCatching {
                        relayClient().unregisterNotificationWakeup(
                            registrationId = NotrusNotificationPrefs.wakeupRegistrationId(
                                applicationContext,
                                currentDeviceId,
                            ),
                        )
                    }
                }
            }
            if (!appInForeground) {
                stopLiveEvents()
            }
            NotrusBackgroundSyncWorker.cancelAll(applicationContext)
            NotrusNotificationService.stop(applicationContext)
        }
    }

    fun updateNotificationRealtimeEnabled(enabled: Boolean) {
        state = state.copy(notificationRealtimeEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_REALTIME_ENABLED, enabled).apply()
        if (state.notificationsEnabled && enabled) {
            NotrusBackgroundSyncWorker.schedulePeriodic(applicationContext)
            NotrusBackgroundSyncWorker.scheduleRolling(applicationContext)
            NotrusBackgroundSyncWorker.enqueueImmediate(applicationContext)
            NotrusNotificationService.startIfAllowed(applicationContext)
        } else {
            NotrusNotificationService.stop(applicationContext)
        }
    }

    fun updateNotificationContentVisibility(value: String) {
        val resolved = NotificationContentVisibility.fromKey(value).key
        state = state.copy(notificationContentVisibility = resolved, errorMessage = null)
        settings.edit().putString(NotrusNotificationPrefs.KEY_NOTIFICATION_CONTENT_VISIBILITY, resolved).apply()
    }

    fun updateNotificationLockscreenVisibility(value: String) {
        val resolved = NotificationLockscreenVisibility.fromKey(value).key
        state = state.copy(notificationLockscreenVisibility = resolved, errorMessage = null)
        settings.edit().putString(NotrusNotificationPrefs.KEY_NOTIFICATION_LOCKSCREEN_VISIBILITY, resolved).apply()
    }

    fun updateNotificationGroupPreviewEnabled(enabled: Boolean) {
        state = state.copy(notificationGroupPreviewEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_GROUP_PREVIEW_ENABLED, enabled).apply()
    }

    fun updateNotificationPrivacyModeOverride(enabled: Boolean) {
        state = state.copy(notificationPrivacyModeOverride = enabled, errorMessage = null)
        settings.edit().putBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_PRIVACY_MODE_OVERRIDE, enabled).apply()
    }

    fun updateNotificationSoundEnabled(enabled: Boolean) {
        state = state.copy(notificationSoundEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_SOUND_ENABLED, enabled).apply()
    }

    fun updateNotificationVibrationEnabled(enabled: Boolean) {
        state = state.copy(notificationVibrationEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(NotrusNotificationPrefs.KEY_NOTIFICATION_VIBRATION_ENABLED, enabled).apply()
    }

    fun updateCallsEnabled(enabled: Boolean) {
        if (enabled && callAudioCompatibilityRejection() != null) {
            state = state.copy(
                callsEnabled = false,
                errorMessage = callAudioCompatibilityRejection(),
            )
            settings.edit().putBoolean(KEY_CALLS_ENABLED, false).apply()
            return
        }
        state = state.copy(
            callsEnabled = enabled,
            activeCall = if (enabled) state.activeCall else null,
            errorMessage = null,
        )
        settings.edit().putBoolean(KEY_CALLS_ENABLED, enabled).apply()
    }

    fun updateCallsExperimentalAudioOverride(enabled: Boolean) {
        val compatibility = audioDiagnostics.compatibility(
            experimentalOverride = enabled,
            diagnosticsPassed = settings.getBoolean(KEY_CALL_AUDIO_DIAGNOSTICS_PASSED, false),
        )
        state = state.copy(
            callsExperimentalAudioOverride = enabled,
            callAudioCompatibility = compatibility,
            callAudioDiagnosticsReport = audioDiagnostics.snapshot(compatibility, state.callAudioDiagnosticsReport.steps),
            callsEnabled = state.callsEnabled && !compatibility.status.startsWith("disabled"),
            errorMessage = if (enabled && compatibility.knownCrashRuntime) {
                "Unsafe native call diagnostics are visible, but calls stay disabled on this firmware because RingRTC crashes in native offer creation."
            } else {
                null
            },
        )
        settings.edit()
            .putBoolean(KEY_CALLS_EXPERIMENTAL_AUDIO_OVERRIDE, enabled)
            .putBoolean(KEY_CALLS_ENABLED, state.callsEnabled && !compatibility.status.startsWith("disabled"))
            .apply()
    }

    fun runAudioCallDiagnostics() {
        if (state.callAudioDiagnosticsRunning) {
            return
        }
        viewModelScope.launch {
            val startingCompatibility = audioDiagnostics.compatibility(
                experimentalOverride = state.callsExperimentalAudioOverride,
                diagnosticsPassed = settings.getBoolean(KEY_CALL_AUDIO_DIAGNOSTICS_PASSED, false),
            )
            state = state.copy(
                callAudioDiagnosticsRunning = true,
                callAudioCompatibility = startingCompatibility,
                callAudioDiagnosticsReport = audioDiagnostics.snapshot(startingCompatibility),
                errorMessage = null,
                statusMessage = "Running Android audio diagnostics...",
            )
            val localReport = audioDiagnostics.runLocalAudioDiagnostics(startingCompatibility)
            val allowUnsafeNativeDiagnostics = state.callsExperimentalAudioOverride && BuildConfig.DEBUG
            val nativeSteps = if (startingCompatibility.knownCrashRuntime) {
                AndroidAudioDiagnostics.blockedWebRtcDiagnosticSteps()
            } else {
                mediaEngine().runNativeDiagnostics(
                    allowKnownCrashRisk = allowUnsafeNativeDiagnostics,
                )
            }
            val steps = localReport.steps + nativeSteps
            val passed = steps.isNotEmpty() && steps.none { it.status == "failed" || it.status == "blocked" }
            val nextCompatibility = audioDiagnostics.compatibility(
                experimentalOverride = state.callsExperimentalAudioOverride,
                diagnosticsPassed = passed,
            )
            val finalReport = audioDiagnostics.snapshot(
                compatibility = nextCompatibility,
                steps = steps,
            )
            val disableCalls = nextCompatibility.status.startsWith("disabled") ||
                (finalReport.hasFailure && !state.callsExperimentalAudioOverride)
            settings.edit()
                .putBoolean(KEY_CALL_AUDIO_DIAGNOSTICS_PASSED, passed)
                .putBoolean(KEY_CALLS_ENABLED, if (disableCalls) false else state.callsEnabled)
                .apply()
            state = state.copy(
                callAudioDiagnosticsRunning = false,
                callAudioCompatibility = nextCompatibility,
                callAudioDiagnosticsReport = finalReport,
                callsEnabled = if (disableCalls) false else state.callsEnabled,
                statusMessage = finalReport.summary,
                errorMessage = if (disableCalls) {
                    "Calls are currently disabled on this device because the Android audio stack failed diagnostics."
                } else {
                    null
                },
            )
        }
    }

    fun updateCallsContactsOnly(enabled: Boolean) {
        state = state.copy(callsContactsOnly = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_CALLS_CONTACTS_ONLY, enabled).apply()
    }

    fun updateCallsVerifiedOnly(enabled: Boolean) {
        state = state.copy(callsVerifiedOnly = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_CALLS_VERIFIED_ONLY, enabled).apply()
    }

    fun updateCallsForceTurnInPrivacyMode(enabled: Boolean) {
        state = state.copy(callsForceTurnInPrivacyMode = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_CALLS_FORCE_TURN_IN_PRIVACY_MODE, enabled).apply()
    }

    fun updateCallForegroundPresentation(value: String) {
        val resolved = when (value) {
            NotrusNotificationPrefs.CALL_PRESENTATION_COMPACT -> NotrusNotificationPrefs.CALL_PRESENTATION_COMPACT
            else -> NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN
        }
        state = state.copy(callForegroundPresentation = resolved, errorMessage = null)
        settings.edit().putString(NotrusNotificationPrefs.KEY_CALL_FOREGROUND_PRESENTATION, resolved).apply()
    }

    fun updateCallBackgroundPresentation(value: String) {
        val resolved = when (value) {
            NotrusNotificationPrefs.CALL_PRESENTATION_NOTIFICATION_ONLY -> NotrusNotificationPrefs.CALL_PRESENTATION_NOTIFICATION_ONLY
            else -> NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN
        }
        state = state.copy(callBackgroundPresentation = resolved, errorMessage = null)
        settings.edit().putString(NotrusNotificationPrefs.KEY_CALL_BACKGROUND_PRESENTATION, resolved).apply()
    }

    fun updateMicrophonePermissionStatus(status: String) {
        state = state.copy(microphonePermissionStatus = status)
    }

    fun onMicrophonePermissionPromptStarted() {
        state = state.copy(
            microphonePermissionStatus = "requesting",
            errorMessage = null,
            statusMessage = "Microphone access is needed before Notrus can start a voice call.",
        )
    }

    fun onMicrophonePermissionDenied(permanentlyDenied: Boolean) {
        state = state.copy(
            microphonePermissionStatus = if (permanentlyDenied) "permanently-denied" else "denied",
            activeCall = state.activeCall?.copy(
                phase = CallPhase.PermissionDenied,
                updatedAt = Instant.now().toString(),
                routingStatus = "Microphone permission required.",
            ),
            errorMessage = if (permanentlyDenied) {
                "Microphone access is disabled. Open Android app settings and allow Microphone to use voice calls."
            } else {
                "Microphone access is required before Notrus can start or answer a voice call."
            },
        )
    }

    fun updateCallRingtoneEnabled(enabled: Boolean) {
        state = state.copy(callRingtoneEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_CALL_RINGTONE_ENABLED, enabled).apply()
        if (!enabled) {
            stopCallCue()
        }
    }

    fun startVoiceCall(threadId: String) {
        val identity = state.currentIdentity ?: run {
            state = state.copy(errorMessage = "Choose a local Android profile before starting a call.")
            return
        }
        val existingCall = state.activeCall
        if (existingCall != null && existingCall.phase !in terminalCallPhases()) {
            state = state.copy(errorMessage = "Finish the current call before starting another one.")
            return
        }
        callAudioCompatibilityRejection()?.let { reason ->
            state = state.copy(errorMessage = reason)
            return
        }
        if (state.microphonePermissionStatus != "granted") {
            state = state.copy(errorMessage = "Microphone permission required. Allow microphone access before starting a voice call.")
            return
        }
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId } ?: run {
            state = state.copy(errorMessage = "This conversation is no longer available. Sync and try again.")
            return
        }
        val remote = callRemoteParticipant(thread, identity.id) ?: run {
            state = state.copy(errorMessage = "Voice calls are currently limited to one-to-one conversations.")
            return
        }
        val rejection = callPreflightRejection(thread, identity.id, remote)
        if (rejection != null) {
            state = state.copy(errorMessage = rejection)
            return
        }
        val now = Instant.now().toString()
        val callId = UUID.randomUUID().toString().lowercase()
        forgetLocallyClosedCall(callId)
        state = state.copy(
            activeCall = ActiveCallState(
                callId = callId,
                threadId = thread.id,
                remoteUserId = remote.id,
                remoteName = remote.displayName.ifBlank { remote.username },
                direction = CallDirection.Outgoing,
                phase = CallPhase.Calling,
                startedAt = now,
                updatedAt = now,
                mediaStatus = "Opening Android microphone for this call...",
                routingStatus = "Starting foreground call audio service...",
            ),
            errorMessage = null,
            statusMessage = "Starting encrypted voice call audio...",
        )
        state.activeCall?.let {
            postCallNotificationIfNeeded(it, foregroundAllowed = true)
            startOrUpdateCallService(it)
        }
        val mediaStatus = prepareLocalCallMedia(muted = false) ?: run {
            state.activeCall?.takeIf { it.callId == callId }?.let {
                postCallNotificationIfNeeded(it, foregroundAllowed = true)
            }
            stopCallService()
            return
        }
        state = state.copy(
            activeCall = state.activeCall?.takeIf { it.callId == callId }?.copy(
                mediaStatus = mediaStatus,
                routingStatus = "Preparing encrypted call signaling...",
                updatedAt = Instant.now().toString(),
            ),
            statusMessage = "Starting encrypted voice call signaling...",
        )
        state.activeCall?.let { rememberCallHistory(it, kind = "call-offer", createdAt = now) }
        scheduleCallTimeout(callId)
        scheduleCallMediaWatchdog(callId)
        playCallCueIfEnabled(incoming = false)
        state.activeCall?.let { postCallNotificationIfNeeded(it, foregroundAllowed = true) }
        state.activeCall?.let { startOrUpdateCallService(it) }
        viewModelScope.launch {
            runCatching {
                postCallSignal(
                    thread = thread,
                    identity = identity,
                    callId = callId,
                    kind = "call-offer",
                    action = "voice-offer",
                )
            }.onSuccess { routingStatus ->
                state = state.copy(
                    activeCall = state.activeCall?.takeIf { it.callId == callId }?.copy(
                        phase = CallPhase.Ringing,
                        updatedAt = Instant.now().toString(),
                        routingStatus = routingStatus,
                    ),
                    statusMessage = "Encrypted call offer sent to ${remote.displayName.ifBlank { remote.username }}.",
                    errorMessage = null,
                )
                state.activeCall?.takeIf { it.callId == callId }?.let {
                    postCallNotificationIfNeeded(it, foregroundAllowed = true)
                    startOrUpdateCallService(it)
                }
                viewModelScope.launch {
                    runCatching {
                        postPendingRingRtcIceCandidates(
                            thread = thread,
                            identity = identity,
                            callId = callId,
                        )
                    }
                }
            }.onFailure { error ->
                stopLocalCallMedia()
                state = state.copy(
                    activeCall = state.activeCall?.takeIf { it.callId == callId }?.copy(
                        phase = CallPhase.Failed,
                        updatedAt = Instant.now().toString(),
                        routingStatus = "Call signaling failed.",
                    ),
                    errorMessage = error.message ?: "Android could not start call signaling.",
                )
                stopCallCue()
                state.activeCall?.takeIf { it.callId == callId }?.let {
                    postCallNotificationIfNeeded(it, foregroundAllowed = true)
                    stopCallService()
                }
            }
        }
    }

    fun acceptActiveCall() {
        val requestedCall = state.activeCall ?: return
        val identity = state.currentIdentity ?: return
        viewModelScope.launch {
            val syncResult = runCatching {
                registerAndSync(
                    identity = identity,
                    preferredThreadId = requestedCall.threadId,
                    presentation = SyncPresentation.Silent,
                )
            }
            if (syncResult.isFailure) {
                state = state.copy(errorMessage = "Could not refresh call state before answering. Sync and try again.")
                return@launch
            }
            if (state.activeCall?.callId != requestedCall.callId) {
                return@launch
            }
            acceptActiveCallAfterFreshSync()
        }
    }

    private fun acceptActiveCallAfterFreshSync() {
        val call = state.activeCall ?: return
        val identity = state.currentIdentity ?: return
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == call.threadId } ?: return
        val staleReason = staleIncomingCallReason(call, thread, identity.id)
        if (staleReason != null) {
            rememberLocallyClosedCall(call.callId)
            rememberCallHistory(call, kind = if (staleReason == "expired") "call-missed" else "call-ended")
            callTimeoutJob?.cancel()
            stopCallCue()
            stopLocalCallMedia()
            state = state.copy(
                activeCall = call.copy(
                    phase = CallPhase.Ended,
                    updatedAt = Instant.now().toString(),
                    routingStatus = if (staleReason == "expired") {
                        "This call invite expired before it was answered."
                    } else {
                        "This call was already closed by the other device."
                    },
                ),
                errorMessage = "This call session is no longer active.",
            )
            NotrusNotificationCenter.cancelCallNotification(applicationContext, call.callId)
            stopCallService()
            return
        }
        callAudioCompatibilityRejection()?.let { reason ->
            rememberLocallyClosedCall(call.callId)
            stopCallCue()
            stopLocalCallMedia()
            state = state.copy(
                activeCall = call.copy(
                    phase = CallPhase.Failed,
                    updatedAt = Instant.now().toString(),
                    mediaStatus = "Android call audio is disabled on this device.",
                    routingStatus = "RingRTC native offer creation is blocked before startup.",
                ),
                errorMessage = reason,
            )
            postTerminalCallSignalIfPossible(
                thread = thread,
                callId = call.callId,
                kind = "call-error",
                action = "voice-error",
            )
            stopCallService()
            return
        }
        if (state.microphonePermissionStatus != "granted") {
            stopCallCue()
            stopLocalCallMedia()
            state = state.copy(
                activeCall = call.copy(
                    phase = CallPhase.PermissionDenied,
                    updatedAt = Instant.now().toString(),
                    routingStatus = "Microphone permission required.",
                ),
                errorMessage = "Microphone permission required. Allow microphone access before answering a voice call.",
            )
            return
        }
        val acceptedAt = Instant.now().toString()
        stopCallCue()
        state = state.copy(
            activeCall = call.copy(
                phase = CallPhase.Connecting,
                updatedAt = acceptedAt,
                connectedAt = acceptedAt,
                mediaStatus = "Opening Android microphone for this call...",
                routingStatus = "Starting foreground call audio service...",
            ),
            errorMessage = null,
        )
        state.activeCall?.takeIf { it.callId == call.callId }?.let {
            postCallNotificationIfNeeded(it, foregroundAllowed = true)
            startOrUpdateCallService(it)
        }
        val mediaStatus = prepareLocalCallMedia(muted = call.muted) ?: run {
            state.activeCall?.takeIf { it.callId == call.callId }?.let {
                postCallNotificationIfNeeded(it, foregroundAllowed = true)
            }
            postTerminalCallSignalIfPossible(
                thread = thread,
                callId = call.callId,
                kind = "call-error",
                action = "voice-error",
            )
            stopCallService()
            return
        }
        state = state.copy(
            activeCall = state.activeCall?.takeIf { it.callId == call.callId }?.copy(
                mediaStatus = mediaStatus,
                routingStatus = "Accepting encrypted call signaling...",
                updatedAt = Instant.now().toString(),
            ),
            errorMessage = null,
        )
        state.activeCall?.takeIf { it.callId == call.callId }?.let {
            rememberCallHistory(it, kind = "call-accepted", createdAt = acceptedAt)
        }
        scheduleCallMediaWatchdog(call.callId)
        state.activeCall?.takeIf { it.callId == call.callId }?.let {
            postCallNotificationIfNeeded(it, foregroundAllowed = true)
            startOrUpdateCallService(it)
        }
        viewModelScope.launch {
            runCatching {
                postCallSignal(
                    thread = thread,
                    identity = identity,
                    callId = call.callId,
                    kind = "call-accepted",
                    action = "voice-accepted",
                )
            }.onSuccess { routingStatus ->
                state = state.copy(
                    activeCall = state.activeCall?.takeIf { it.callId == call.callId }?.copy(
                        phase = CallPhase.Connecting,
                        updatedAt = Instant.now().toString(),
                        connectedAt = state.activeCall?.connectedAt ?: acceptedAt,
                        routingStatus = routingStatus,
                    ),
                    statusMessage = "Encrypted call signaling accepted.",
                    errorMessage = null,
                )
                state.activeCall?.takeIf { it.callId == call.callId }?.let {
                    postCallNotificationIfNeeded(it, foregroundAllowed = true)
                    startOrUpdateCallService(it)
                }
                val refreshedThread = (state.threads + state.archivedThreads)
                    .firstOrNull { it.id == call.threadId }
                    ?: thread
                runCatching {
                    postCallSignal(
                        thread = refreshedThread,
                        identity = identity,
                        callId = call.callId,
                        kind = "call-answer",
                        action = "voice-answer",
                    )
                }.onSuccess { answerRoutingStatus ->
                    state = state.copy(
                        activeCall = state.activeCall?.takeIf { it.callId == call.callId }?.copy(
                            routingStatus = answerRoutingStatus,
                            updatedAt = Instant.now().toString(),
                        ),
                    )
                    viewModelScope.launch {
                        runCatching {
                            postPendingRingRtcIceCandidates(
                                thread = refreshedThread,
                                identity = identity,
                                callId = call.callId,
                            )
                        }
                    }
                }.onFailure { answerError ->
                    rememberLocallyClosedCall(call.callId)
                    stopLocalCallMedia()
                    stopCallCue()
                    state = state.copy(
                        activeCall = state.activeCall?.takeIf { it.callId == call.callId }?.copy(
                            phase = CallPhase.Failed,
                            updatedAt = Instant.now().toString(),
                            routingStatus = "Call media answer failed.",
                        ),
                        errorMessage = answerError.message ?: "Android could not create the call media answer.",
                    )
                    postTerminalCallSignalIfPossible(
                        thread = thread,
                        callId = call.callId,
                        kind = "call-error",
                        action = "voice-error",
                    )
                }
            }.onFailure { error ->
                rememberLocallyClosedCall(call.callId)
                callTimeoutJob?.cancel()
                stopLocalCallMedia()
                stopCallCue()
                state = state.copy(
                    activeCall = state.activeCall?.takeIf { it.callId == call.callId }?.copy(
                        phase = CallPhase.Ended,
                        updatedAt = Instant.now().toString(),
                        routingStatus = "This call session is no longer active.",
                    ),
                    errorMessage = error.message ?: "Android could not accept the call.",
                )
                NotrusNotificationCenter.cancelCallNotification(applicationContext, call.callId)
                stopCallService()
            }
        }
    }

    fun declineActiveCall() {
        endOrRejectActiveCall(kind = "call-rejected", action = "voice-rejected", finalPhase = CallPhase.Ended)
    }

    fun endActiveCall() {
        endOrRejectActiveCall(kind = "call-ended", action = "voice-ended", finalPhase = CallPhase.Ended)
    }

    fun dismissActiveCall() {
        state.activeCall?.let {
            rememberLocallyClosedCall(it.callId)
            NotrusNotificationCenter.cancelCallNotification(applicationContext, it.callId)
        }
        callTimeoutJob?.cancel()
        stopCallCue()
        stopLocalCallMedia()
        stopCallService()
        state = state.copy(activeCall = null, errorMessage = null)
    }

    fun toggleActiveCallMuted() {
        val muted = state.activeCall?.muted != true
        callMediaEngine?.setMuted(muted)
        state = state.copy(activeCall = state.activeCall?.copy(muted = muted))
    }

    fun toggleActiveCallSpeaker() {
        val callId = state.activeCall?.callId
        val speakerEnabled = state.activeCall?.speakerEnabled != true
        applyCallAudioRoute(speakerEnabled)
        state = state.copy(activeCall = state.activeCall?.copy(speakerEnabled = speakerEnabled))
        if (callId != null) {
            settleCallAudioRoute(callId)
        }
    }

    fun updateSendReadReceiptsToOthers(enabled: Boolean) {
        state = state.copy(sendReadReceiptsToOthers = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_SEND_READ_RECEIPTS_TO_OTHERS, enabled).apply()
        if (enabled) {
            state.selectedThreadId?.let(::sendReadReceiptForThreadId)
        }
    }

    fun updateShowReadReceiptsFromOthers(enabled: Boolean) {
        state = state.copy(showReadReceiptsFromOthers = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_SHOW_READ_RECEIPTS_FROM_OTHERS, enabled).apply()
    }

    fun updateVisualEffects(enabled: Boolean) {
        state = state.copy(visualEffectsEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_VISUAL_EFFECTS_ENABLED, enabled).apply()
    }

    fun updateHapticFeedback(enabled: Boolean) {
        state = state.copy(hapticFeedbackEnabled = enabled, errorMessage = null)
        settings.edit().putBoolean(KEY_HAPTIC_FEEDBACK_ENABLED, enabled).apply()
    }

    fun updateColorTheme(themeKey: String) {
        val resolved = NotrusColorTheme.fromKey(themeKey).key
        state = state.copy(colorThemePreset = resolved, errorMessage = null)
        settings.edit().putString(KEY_COLOR_THEME_PRESET, resolved).apply()
    }

    fun updateThemeMode(themeModeKey: String) {
        val resolved = NotrusThemeMode.fromKey(themeModeKey).key
        state = state.copy(themeMode = resolved, errorMessage = null)
        settings.edit().putString(KEY_THEME_MODE, resolved).apply()
    }

    fun updateOnboardingDisplayName(value: String) {
        state = state.copy(onboardingDisplayName = value)
    }

    fun updateOnboardingUsername(value: String) {
        state = state.copy(
            onboardingUsername = value.lowercase().filter { it.isLetterOrDigit() || it == '_' || it == '.' },
        )
    }

    fun updateExportPassphrase(value: String) {
        state = state.copy(exportPassphrase = value)
    }

    fun updateImportPassphrase(value: String) {
        state = state.copy(importPassphrase = value)
    }

    fun updateChatBackupPassphrase(value: String) {
        state = state.copy(chatBackupPassphrase = value)
    }

    fun updateChatBackupImportPassphrase(value: String) {
        state = state.copy(chatBackupImportPassphrase = value)
    }

    fun canChooseRecoveryExportDestination(): Boolean {
        if (state.currentIdentity == null) {
            state = state.copy(errorMessage = "Choose a local Android profile before exporting account recovery.")
            return false
        }
        if (state.exportPassphrase.trim().length < 8) {
            state = state.copy(errorMessage = "Use an account-recovery export passphrase with at least 8 characters.")
            return false
        }
        return true
    }

    fun canChooseRecoveryImportFile(): Boolean {
        if (state.importPassphrase.trim().length < 8) {
            state = state.copy(errorMessage = "Use the recovery archive passphrase before choosing a file.")
            return false
        }
        return true
    }

    fun canChooseChatBackupExportDestination(): Boolean {
        if (state.currentIdentity == null) {
            state = state.copy(errorMessage = "Choose a local Android profile before exporting chat history.")
            return false
        }
        if (state.chatBackupPassphrase.trim().length < 8) {
            state = state.copy(errorMessage = "Use a chat-backup passphrase with at least 8 characters before choosing where to save.")
            return false
        }
        return true
    }

    fun canChooseChatBackupImportFile(): Boolean {
        if (state.currentIdentity == null) {
            state = state.copy(errorMessage = "Recover or create the account before restoring chat history.")
            return false
        }
        if (state.chatBackupImportPassphrase.trim().length < 8) {
            state = state.copy(errorMessage = "Use the chat-backup passphrase before choosing a backup file.")
            return false
        }
        return true
    }

    fun updateWitnessOrigins(value: String) {
        state = state.copy(witnessOriginsInput = value, errorMessage = null)
        settings.edit().putString(KEY_WITNESS_ORIGINS, value).apply()
    }

    fun updateDirectoryQuery(value: String) {
        state = state.copy(directoryQuery = value, errorMessage = null)
    }

    fun updateDraftText(value: String) {
        state = state.copy(draftText = value)
    }

    fun addPendingAttachment(uri: Uri) {
        val thread = state.selectedThread
        if (thread == null) {
            state = state.copy(errorMessage = "Open a conversation before adding attachments on Android.")
            return
        }
        if (!thread.supported || thread.protocol !in setOf(DIRECT_PROTOCOL, GROUP_PROTOCOL)) {
            state = state.copy(errorMessage = "Android attachment send is available on standards direct and group chats only.")
            return
        }
        if (state.pendingAttachments.size >= MAX_PENDING_ATTACHMENT_DRAFTS) {
            state = state.copy(errorMessage = "Android currently allows up to $MAX_PENDING_ATTACHMENT_DRAFTS attachments per message.")
            return
        }

        viewModelScope.launch {
            runCatching {
                val draft = resolveAttachmentDraft(uri)
                if (state.pendingAttachments.any { it.uri == draft.uri }) {
                    return@runCatching
                }
                val updated = (state.pendingAttachments + draft).take(MAX_PENDING_ATTACHMENT_DRAFTS)
                state = state.copy(
                    pendingAttachments = updated,
                    statusMessage = "Added ${draft.fileName} to this Android message.",
                    errorMessage = null,
                )
            }.onFailure { error ->
                state = state.copy(errorMessage = error.message)
            }
        }
    }

    fun removePendingAttachment(attachmentId: String) {
        state = state.copy(
            pendingAttachments = state.pendingAttachments.filterNot { it.id == attachmentId },
            errorMessage = null,
        )
    }

    fun saveAttachment(
        activity: FragmentActivity,
        threadId: String,
        reference: SecureAttachmentReference,
        destinationUri: Uri,
    ) {
        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize decrypting and exporting an encrypted attachment on Android.")) {
                return@launch
            }
            state = state.copy(errorMessage = null, statusMessage = "Decrypting and saving attachment on Android...")
            runCatching {
                val thread = state.threads.firstOrNull { it.id == threadId }
                    ?: error("This Android conversation is no longer available. Sync and try again.")
                var mailboxHandle = thread.mailboxHandle
                    ?: error("This Android conversation is missing its mailbox handle.")
                var deliveryCapability = thread.deliveryCapability
                    ?: error("This Android conversation is missing its delivery capability.")

                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                val encrypted = runCatching {
                    relayClient().fetchAttachment(
                        mailboxHandle = mailboxHandle,
                        deliveryCapability = deliveryCapability,
                        attachmentId = reference.id,
                    )
                }.recoverCatching { error ->
                    if (!shouldRefreshMailboxCapability(error)) {
                        throw error
                    }
                    val refreshedRoute = refreshMailboxRouteForAttachment(
                        threadId = threadId,
                        fallbackMailboxHandle = mailboxHandle,
                        fallbackDeliveryCapability = deliveryCapability,
                    )
                    mailboxHandle = refreshedRoute.first
                    deliveryCapability = refreshedRoute.second
                    relayClient().fetchAttachment(
                        mailboxHandle = mailboxHandle,
                        deliveryCapability = deliveryCapability,
                        attachmentId = reference.id,
                    )
                }.getOrThrow()
                applicationContext.contentResolver.openOutputStream(destinationUri, "w")?.use { output ->
                    if (encrypted.transport == AttachmentCrypto.ChunkedTransport) {
                        AttachmentCrypto.verifyChunkedManifest(encrypted, reference)
                        encrypted.chunks.sortedBy { it.index }.forEach { descriptor ->
                            val chunk = runCatching {
                                relayClient().fetchAttachmentChunk(
                                    mailboxHandle = mailboxHandle,
                                    deliveryCapability = deliveryCapability,
                                    attachmentId = reference.id,
                                    index = descriptor.index,
                                )
                            }.recoverCatching { error ->
                                if (!shouldRefreshMailboxCapability(error)) {
                                    throw error
                                }
                                val refreshedRoute = refreshMailboxRouteForAttachment(
                                    threadId = threadId,
                                    fallbackMailboxHandle = mailboxHandle,
                                    fallbackDeliveryCapability = deliveryCapability,
                                )
                                mailboxHandle = refreshedRoute.first
                                deliveryCapability = refreshedRoute.second
                                relayClient().fetchAttachmentChunk(
                                    mailboxHandle = mailboxHandle,
                                    deliveryCapability = deliveryCapability,
                                    attachmentId = reference.id,
                                    index = descriptor.index,
                                )
                            }.getOrThrow()
                            output.write(AttachmentCrypto.openAttachmentChunk(encrypted, chunk, reference))
                        }
                    } else {
                        output.write(AttachmentCrypto.openAttachment(encrypted, reference))
                    }
                } ?: error("Android could not open the selected destination.")
                state = state.copy(
                    statusMessage = "Saved ${reference.fileName} to the selected location.",
                    errorMessage = null,
                )
            }.onFailure { error ->
                state = state.copy(errorMessage = error.message)
            }
        }
    }

    fun selectThread(threadId: String) {
        val sameThread = state.selectedThreadId == threadId
        val knownThread = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId }
        if (knownThread == null) {
            state = state.copy(errorMessage = "That conversation is not available locally. Sync before opening it from call history.")
            return
        }
        state = state.copy(
            selectedThreadId = threadId,
            draftText = if (sameThread) state.draftText else "",
            pendingAttachments = if (sameThread) state.pendingAttachments else emptyList(),
            errorMessage = null,
        )
        sendReadReceiptForThreadId(threadId)
    }

    fun openCallHistoryThread(activity: FragmentActivity, threadId: String, remoteUserId: String?) {
        val identity = state.currentIdentity ?: return
        val selected = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId }
        val directRemoteUserId = remoteUserId
            ?: selected
                ?.takeIf { it.protocol == DIRECT_PROTOCOL }
                ?.participantIds
                ?.firstOrNull { it != identity.id }
        if (!directRemoteUserId.isNullOrBlank()) {
            val visibleDirect = state.threads.firstOrNull { thread ->
                thread.protocol == DIRECT_PROTOCOL &&
                    thread.participantIds.toSet() == setOf(identity.id, directRemoteUserId)
            }
            if (visibleDirect != null) {
                selectThread(visibleDirect.id)
                return
            }
            val archivedDirect = state.archivedThreads.firstOrNull { thread ->
                thread.protocol == DIRECT_PROTOCOL &&
                    thread.participantIds.toSet() == setOf(identity.id, directRemoteUserId)
            }
            if (archivedDirect != null) {
                restoreConversation(archivedDirect.id)
                state = state.copy(statusMessage = "Restored archived call conversation.")
                return
            }
            openDirectChat(activity, directRemoteUserId)
            return
        }
        selectThread(threadId)
    }

    fun clearSelectedThread() {
        state = state.copy(
            selectedThreadId = null,
            draftText = "",
            pendingAttachments = emptyList(),
            errorMessage = null,
        )
    }

    private fun sendReadReceiptForThreadId(threadId: String) {
        if (!state.sendReadReceiptsToOthers) {
            return
        }
        val identity = state.currentIdentity ?: return
        val thread = state.threads.firstOrNull { it.id == threadId } ?: return
        val latestRemoteMessage = thread.messages.lastOrNull { it.senderId != identity.id } ?: return
        if (lastSentReadReceiptByThread[thread.id] == latestRemoteMessage.id) {
            return
        }
        val mailboxHandle = thread.mailboxHandle ?: return
        val deliveryCapability = thread.deliveryCapability ?: return
        viewModelScope.launch {
            runCatching {
                relayClient().postReadReceipt(
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    lastReadMessageId = latestRemoteMessage.id,
                    readAt = Instant.now().toString(),
                )
                lastSentReadReceiptByThread[thread.id] = latestRemoteMessage.id
            }
        }
    }

    private fun readReceiptSummaryFor(
        message: RelayMessage,
        thread: RelayThread,
        participants: List<RelayUser>,
        identityId: String,
    ): String? {
        if (!state.showReadReceiptsFromOthers) {
            return null
        }
        if (message.senderId != identityId) {
            return null
        }
        val messageIndex = thread.messages.indexOfFirst { it.id == message.id }
        if (messageIndex < 0) {
            return null
        }
        val indexByMessageId = thread.messages.mapIndexed { index, relayMessage ->
            relayMessage.id to index
        }.toMap()
        val readers = thread.readReceipts
            .asSequence()
            .filter { it.userId != identityId }
            .filter { receipt -> (indexByMessageId[receipt.lastReadMessageId] ?: -1) >= messageIndex }
            .mapNotNull { receipt -> participants.firstOrNull { it.id == receipt.userId }?.displayName }
            .distinct()
            .sorted()
            .toList()
        return when (readers.size) {
            0 -> null
            1 -> "Read by ${readers.first()}"
            else -> "Read by ${readers.size} people"
        }
    }

    private fun deliveryReceiptSummaryFor(
        message: RelayMessage,
        thread: RelayThread,
        participants: List<RelayUser>,
        identityId: String,
    ): String? {
        if (message.senderId != identityId) {
            return null
        }
        val messageIndex = thread.messages.indexOfFirst { it.id == message.id }
        if (messageIndex < 0) {
            return null
        }
        val indexByMessageId = thread.messages.mapIndexed { index, relayMessage ->
            relayMessage.id to index
        }.toMap()
        val deliveredTo = thread.deliveryReceipts
            .asSequence()
            .filter { it.userId != identityId }
            .filter { receipt -> (indexByMessageId[receipt.lastDeliveredMessageId] ?: -1) >= messageIndex }
            .mapNotNull { receipt -> participants.firstOrNull { it.id == receipt.userId }?.displayName }
            .distinct()
            .sorted()
            .toList()
        return when (deliveredTo.size) {
            0 -> null
            1 -> "Delivered to ${deliveredTo.first()}"
            else -> "Delivered to ${deliveredTo.size} people"
        }
    }

    private fun messageInfoTextFor(
        message: RelayMessage,
        thread: RelayThread,
        participants: List<RelayUser>,
        identityId: String,
        status: String,
    ): String {
        val lines = mutableListOf("Sent: ${message.createdAt}")
        if (message.senderId == identityId) {
            val indexByMessageId = thread.messages.mapIndexed { index, relayMessage ->
                relayMessage.id to index
            }.toMap()
            val messageIndex = indexByMessageId[message.id] ?: -1
            val recipients = participants
                .filter { it.id != identityId }
                .sortedBy { it.displayName }
            val deliveredByUserId = thread.deliveryReceipts
                .filter { receipt -> (indexByMessageId[receipt.lastDeliveredMessageId] ?: -1) >= messageIndex }
                .associateBy { it.userId }
            val readByUserId = thread.readReceipts
                .filter { receipt -> (indexByMessageId[receipt.lastReadMessageId] ?: -1) >= messageIndex }
                .associateBy { it.userId }
            fun deliveredLabels(): List<String> =
                recipients.mapNotNull { recipient ->
                    deliveredByUserId[recipient.id]?.let { "${recipient.displayName} — ${it.deliveredAt}" }
                }
            fun readLabels(): List<String> =
                recipients.mapNotNull { recipient ->
                    readByUserId[recipient.id]?.let { "${recipient.displayName} — ${it.readAt}" }
                }
            fun missingNames(ids: Set<String>): String =
                recipients.filterNot { ids.contains(it.id) }.map { it.displayName }.ifEmpty { listOf("None") }.joinToString(", ")
            val delivered = deliveredLabels()
            lines += "Delivered to: ${delivered.ifEmpty { listOf("None yet") }.joinToString(", ")}"
            if (state.showReadReceiptsFromOthers) {
                val read = readLabels()
                lines += "Read by: ${read.ifEmpty { listOf("None yet") }.joinToString(", ")}"
            } else {
                lines += "Read by: hidden on this device"
            }
            lines += "Not delivered yet: ${missingNames(deliveredByUserId.keys)}"
            lines += "Failed: None reported"
        } else {
            lines += "Delivered: stored on this device after sync"
            lines += if (state.showReadReceiptsFromOthers) {
                "Read: local to this device"
            } else {
                "Read: hidden on this device"
            }
        }
        if (status != "ok") {
            lines += "State: ${messageStatusText(status)}"
        }
        return lines.joinToString("\n")
    }

    private fun messageStatusText(status: String): String =
        when (status) {
            "invalid" -> "Could not decrypt or validate this message."
            "missing-local-state" -> "Local plaintext/session state is unavailable on this device."
            "ok" -> "Readable"
            else -> status
        }

    fun onAppForegroundChanged(inForeground: Boolean) {
        appInForeground = inForeground
        NotrusNotificationPrefs.setAppForeground(applicationContext, inForeground)
        if (inForeground) {
            val identity = state.currentIdentity
            if (identity != null && !state.isBusy) {
                viewModelScope.launch {
                    if (sessionIsUsable()) {
                        startLiveEventsIfPossible()
                    } else {
                        registerAndSync(identity, presentation = SyncPresentation.Silent)
                    }
                }
            } else {
                startLiveEventsIfPossible()
            }
        } else {
            if (state.notificationsEnabled) {
                if (state.notificationRealtimeEnabled) {
                    NotrusNotificationService.startIfAllowed(applicationContext)
                }
                NotrusBackgroundSyncWorker.enqueueImmediate(applicationContext)
                stopLiveEvents()
            } else {
                stopLiveEvents()
            }
        }
    }

    fun lockForDeviceLock() {
        if (!vaultStore.hasCatalog()) {
            return
        }
        if (state.vaultLocked &&
            state.currentIdentity == null &&
            state.threads.isEmpty() &&
            state.archivedThreads.isEmpty()
        ) {
            return
        }
        stopLiveEvents()
        stopCallCue()
        stopLocalCallMedia()
        stopCallService()
        updateRelaySession(null)
        state = state.copy(
            vaultLocked = true,
            currentIdentity = null,
            currentDirectoryCode = null,
            profiles = emptyList(),
            contacts = emptyList(),
            directoryResults = emptyList(),
            threads = emptyList(),
            archivedThreads = emptyList(),
            threadRecords = emptyMap(),
            selectedThreadId = null,
            draftText = "",
            pendingAttachments = emptyList(),
            activeCall = null,
            linkedDeviceEvents = emptyList(),
            linkedDevices = emptyList(),
            relayHealth = null,
            transparency = TransparencyVerificationResult.empty,
            transparencyResetAvailable = false,
            exportPassphrase = "",
            importPassphrase = "",
            chatBackupPassphrase = "",
            chatBackupImportPassphrase = "",
            isBusy = false,
            showSyncProgress = false,
            statusMessage = "Device locked. Unlock Notrus again to reopen the encrypted local vault.",
            errorMessage = null,
        )
    }

    fun onNotificationPermissionResult(granted: Boolean) {
        if (!granted) {
            updateNotificationsEnabled(false)
            state = state.copy(
                errorMessage = "Android notification permission is required for background message alerts.",
            )
            return
        }
        if (!state.notificationsEnabled) {
            return
        }
        NotrusNotificationCenter.ensureChannels(applicationContext)
        NotrusBackgroundSyncWorker.enqueueImmediate(applicationContext)
        if (state.notificationRealtimeEnabled) {
            NotrusNotificationService.startIfAllowed(applicationContext)
        }
        startLiveEventsIfPossible()
    }

    fun openThreadFromNotification(threadId: String?, identityId: String?) {
        val normalizedThreadId = threadId?.trim().orEmpty()
        if (normalizedThreadId.isBlank()) {
            return
        }
        if (!identityId.isNullOrBlank() && state.currentIdentity?.id != identityId) {
            val targetIdentity = state.profiles.firstOrNull { it.id == identityId }
            if (targetIdentity != null) {
                pendingNotificationThreadId = normalizedThreadId
                switchProfile(identityId)
                return
            }
        }

        if (state.threads.any { it.id == normalizedThreadId }) {
            selectThread(normalizedThreadId)
            return
        }

        pendingNotificationThreadId = normalizedThreadId
        state.currentIdentity?.let { identity ->
            viewModelScope.launch {
                registerAndSync(
                    identity = identity,
                    preferredThreadId = normalizedThreadId,
                    presentation = SyncPresentation.Silent,
                )
            }
        }
    }

    fun handleCallNotificationAction(action: String?, callId: String?, threadId: String?, identityId: String?) {
        val normalizedAction = action?.trim().orEmpty()
        if (normalizedAction.isBlank()) {
            openThreadFromNotification(threadId, identityId)
            return
        }
        val activeCall = state.activeCall
        if (!callId.isNullOrBlank() && activeCall?.callId != callId) {
            pendingCallNotificationAction = PendingCallNotificationAction(
                action = normalizedAction,
                callId = callId,
                threadId = threadId?.trim().orEmpty(),
                identityId = identityId?.trim().orEmpty(),
            )
            state = state.copy(statusMessage = "Refreshing call state...")
            val identity = if (!identityId.isNullOrBlank() && state.currentIdentity?.id != identityId) {
                state.profiles.firstOrNull { it.id == identityId }
            } else {
                state.currentIdentity
            }
            if (identity != null && state.currentIdentity?.id != identity.id) {
                pendingNotificationThreadId = threadId?.trim().orEmpty().takeIf { it.isNotBlank() }
                switchProfile(identity.id)
                return
            }
            state.currentIdentity?.let { current ->
                viewModelScope.launch {
                    registerAndSync(
                        identity = current,
                        preferredThreadId = threadId?.trim().orEmpty().takeIf { it.isNotBlank() },
                        presentation = SyncPresentation.Silent,
                    )
                    drainPendingCallNotificationAction()
                }
            } ?: run {
                callId.takeIf { it.isNotBlank() }?.let {
                    NotrusNotificationCenter.cancelCallNotification(applicationContext, it)
                }
            }
            return
        }
        performCallNotificationAction(normalizedAction, callId)
    }

    fun openCallFromNotification(callId: String?, threadId: String?, identityId: String?) {
        val normalizedCallId = callId?.trim().orEmpty()
        if (normalizedCallId.isBlank()) {
            return
        }
        val activeCall = state.activeCall
        if (activeCall?.callId == normalizedCallId) {
            state = state.copy(statusMessage = "Call screen opened.")
            return
        }
        pendingCallNotificationAction = PendingCallNotificationAction(
            action = "",
            callId = normalizedCallId,
            threadId = threadId?.trim().orEmpty(),
            identityId = identityId?.trim().orEmpty(),
        )
        state = state.copy(statusMessage = "Refreshing call state...")
        val identity = if (!identityId.isNullOrBlank() && state.currentIdentity?.id != identityId) {
            state.profiles.firstOrNull { it.id == identityId }
        } else {
            state.currentIdentity
        }
        if (identity != null && state.currentIdentity?.id != identity.id) {
            switchProfile(identity.id)
            return
        }
        state.currentIdentity?.let { current ->
            viewModelScope.launch {
                registerAndSync(
                    identity = current,
                    preferredThreadId = threadId?.trim().orEmpty().takeIf { it.isNotBlank() },
                    presentation = SyncPresentation.Silent,
                )
                drainPendingCallNotificationAction()
            }
        }
    }

    private fun drainPendingCallNotificationAction() {
        val pending = pendingCallNotificationAction ?: return
        pendingCallNotificationAction = null
        val activeCall = state.activeCall
        if (activeCall?.callId == pending.callId) {
            if (pending.action.isNotBlank()) {
                performCallNotificationAction(pending.action, pending.callId)
            } else {
                state = state.copy(statusMessage = "Call screen opened.")
            }
            return
        }
        if (pending.action == NotrusNotificationCenter.ACTION_CALL_DECLINE ||
            pending.action == NotrusNotificationCenter.ACTION_CALL_END
        ) {
            rememberLocallyClosedCall(pending.callId)
        }
        NotrusNotificationCenter.cancelCallNotification(applicationContext, pending.callId)
        state = state.copy(statusMessage = "Call session is no longer active.")
    }

    private fun performCallNotificationAction(action: String, callId: String?) {
        when (action) {
            NotrusNotificationCenter.ACTION_CALL_ANSWER -> acceptActiveCall()
            NotrusNotificationCenter.ACTION_CALL_DECLINE -> {
                callId?.takeIf { it.isNotBlank() }?.let {
                    rememberLocallyClosedCall(it)
                    NotrusNotificationCenter.cancelCallNotification(applicationContext, it)
                }
                declineActiveCall()
            }
            NotrusNotificationCenter.ACTION_CALL_END -> {
                callId?.takeIf { it.isNotBlank() }?.let {
                    rememberLocallyClosedCall(it)
                    NotrusNotificationCenter.cancelCallNotification(applicationContext, it)
                }
                endActiveCall()
            }
        }
    }

    fun dismissStatusMessage(expectedMessage: String? = null) {
        if (expectedMessage == null || state.statusMessage == expectedMessage) {
            state = state.copy(statusMessage = DefaultStatusMessage)
        }
    }

    fun dismissErrorMessage(expectedMessage: String? = null) {
        if (expectedMessage == null || state.errorMessage == expectedMessage) {
            state = state.copy(errorMessage = null)
        }
    }

    fun resetTransparencyTrust() {
        val relayOrigin = runCatching { RelayClient.validateOrigin(state.relayOriginInput.ifBlank { defaultRemoteRelayOrigin }) }
            .getOrNull() ?: return
        clearPinnedValue(KEY_TRANSPARENCY_PINS, relayOrigin)
        clearPinnedValue(KEY_TRANSPARENCY_SIGNER_PINS, relayOrigin)
        state = state.copy(
            transparencyResetAvailable = false,
            statusMessage = "Reset Android transparency trust for this relay. Syncing the current key-directory state again...",
            errorMessage = null,
        )
        val identity = state.currentIdentity ?: return
        viewModelScope.launch {
            registerAndSync(identity)
        }
    }

    fun unlock(activity: FragmentActivity) {
        viewModelScope.launch {
            val available = BiometricGate.isAvailable(activity)
            if (!available) {
                state = state.copy(
                    errorMessage = "This Android profile requires device authentication, but no biometric or device-credential unlock is available here.",
                )
                return@launch
            }

            val unlocked = BiometricGate.authenticate(
                activity = activity,
                executor = activity.mainExecutor,
                title = "Unlock Notrus",
                subtitle = "Open the encrypted local vault for identities and relay state.",
            )

            if (!unlocked) {
                state = state.copy(errorMessage = "Vault unlock was cancelled.")
                return@launch
            }

            val catalog = vaultStore.loadCatalog()
            val profiles = catalog.identities.map { it.identity }
            val current = catalog.identities.firstOrNull { it.identity.id == catalog.activeIdentityId }?.identity
                ?: profiles.firstOrNull()
            updateRelaySession(null)

                state = state.copy(
                    currentDevice = deviceIdentityProvider.descriptor(applicationContext, appInstanceId),
                    vaultLocked = false,
                    integrityReport = DeviceRiskSignals.capture(applicationContext),
                    profiles = profiles,
                    currentIdentity = current,
                    currentDirectoryCode = current?.directoryCode,
                    pendingAttachments = emptyList(),
                    statusMessage = "Vault unlocked on this Android device.",
                    errorMessage = null,
                )
            refreshDeviceInventory(catalog = catalog, currentDevice = state.currentDevice)
            lastSensitiveAuthAtMs = System.currentTimeMillis()

            if (current != null) {
                registerAndSync(current)
            }
        }
    }

    fun createProfile() {
        val displayName = state.onboardingDisplayName.trim()
        val username = state.onboardingUsername.trim().lowercase()

        if (displayName.length < 2 || username.length < 3) {
            state = state.copy(errorMessage = "Choose a display name and a username with at least 3 characters.")
            return
        }
        val localCatalog = vaultStore.loadCatalog()
        val existingLocal = localCatalog.identities.firstOrNull { it.identity.username.equals(username, ignoreCase = true) }
        if (existingLocal != null) {
            state = state.copy(
                errorMessage = "That username is already stored locally on this device as ${existingLocal.identity.displayName} (${existingLocal.identity.id}). Delete or switch that profile first.",
            )
            refreshDeviceInventory(catalog = localCatalog, currentDevice = state.currentDevice)
            return
        }

        viewModelScope.launch {
            state = state.copy(isBusy = true, errorMessage = null, statusMessage = "Creating a hardware-backed Android identity...")
            var generatedIdentityId: String? = null
            runCatching {
                val relayOrigin = RelayClient.validateOrigin(state.relayOriginInput.ifBlank { defaultRemoteRelayOrigin })
                val currentDevice = deviceIdentityProvider.descriptor(applicationContext, appInstanceId)
                state = state.copy(currentDevice = currentDevice)
                val hardware = identityProvider.createIdentity(username = username, displayName = displayName)
                generatedIdentityId = hardware.userId
                val recovery = RecoveryKeyManager.create()
                val standards = StandardsSignalClient.createIdentity()
                val identity = LocalIdentity(
                    id = hardware.userId,
                    username = hardware.username,
                    displayName = hardware.displayName,
                    createdAt = Instant.now().toString(),
                    directoryCode = null,
                    storageMode = hardware.storageMode,
                    fingerprint = hardware.fingerprint,
                    recoveryFingerprint = recovery.fingerprint,
                    recoveryPublicJwk = recovery.publicJwk,
                    signingPublicJwk = hardware.signingPublicJwk,
                    encryptionPublicJwk = hardware.encryptionPublicJwk,
                    prekeyCreatedAt = hardware.prekeyCreatedAt,
                    prekeyFingerprint = hardware.prekeyFingerprint,
                    prekeyPublicJwk = hardware.prekeyPublicJwk,
                    prekeySignature = hardware.prekeySignature,
                    standardsSignalReady = true,
                    standardsMlsReady = false,
                    standardsSignalBundle = standards.bundle,
                    standardsSignalState = standards.state,
                )
                val client = relayClient(relayOrigin)
                val relayHealth = client.health()
                val registered = client.register(identity)
                updateRelaySession(registered.session, identityId = identity.id)
                val registeredIdentity = mergeRegisteredIdentity(identity, registered.user)
                saveIdentity(registeredIdentity, recovery.recoveryRepresentation)
                state = state.copy(
                    currentDevice = currentDevice,
                    linkedDeviceEvents = registered.deviceEvents,
                    linkedDevices = registered.devices,
                    relayHealth = relayHealth,
                )
                registerAndSync(registeredIdentity)
            }.onFailure { error ->
                generatedIdentityId?.let { identityProvider.deleteIdentityAliases(it) }
                updateRelaySession(null, identityId = generatedIdentityId)
                state = state.copy(
                    isBusy = false,
                    errorMessage = renderProfileCreationError(error, username),
                )
            }
        }
    }

    fun prepareCurrentProfileExport(activity: FragmentActivity, onReady: (String) -> Unit) {
        val identity = state.currentIdentity ?: run {
            state = state.copy(errorMessage = "Choose a local Android profile before exporting a recovery archive.")
            return
        }
        val passphrase = state.exportPassphrase.trim()
        if (passphrase.length < 8) {
            state = state.copy(errorMessage = "Use an export passphrase with at least 8 characters.")
            return
        }

        viewModelScope.launch {
            try {
                if (!authorizeSensitiveOperation(activity, "Authorize exporting this Android recovery archive.", maxAgeMs = 0L)) {
                    return@launch
                }
                state = state.copy(
                    isBusy = true,
                    errorMessage = null,
                    statusMessage = "Encrypting the Android recovery archive...",
                )
                val archiveBytes = withContext(Dispatchers.IO) {
                    val record = currentStoredRecord(identity.id)
                        ?: error("The local Android profile record is missing from the encrypted vault.")
                    RecoveryArchiveManager.exportAndroidTransferArchive(record, passphrase)
                }
                require(archiveBytes.isNotEmpty()) {
                    "Android refused to export an empty recovery archive."
                }
                preparedProfileExport = PreparedAndroidArchiveExport(
                    bytes = archiveBytes,
                    displayName = identity.displayName,
                    successMessage = "Exported ${identity.displayName}'s encrypted Android recovery archive.",
                )
                state = state.copy(
                    isBusy = false,
                    statusMessage = "Choose where to save ${identity.displayName}'s encrypted recovery archive.",
                    errorMessage = null,
                )
                onReady(RecoveryArchiveManager.suggestedExportFileName(identity.username))
            } catch (error: Throwable) {
                preparedProfileExport = null
                state = state.copy(
                    isBusy = false,
                    errorMessage = error.message ?: "Android export failed.",
                )
            }
        }
    }

    fun completePreparedProfileExport(destination: Uri?) {
        completePreparedExport(
            prepared = preparedProfileExport,
            destination = destination,
            clearPrepared = { preparedProfileExport = null },
            clearPassphrase = { state = state.copy(exportPassphrase = "") },
            cancelledMessage = "Cancelled Android recovery archive export before writing a file.",
        )
    }

    private fun completePreparedExport(
        prepared: PreparedAndroidArchiveExport?,
        destination: Uri?,
        clearPrepared: () -> Unit,
        clearPassphrase: () -> Unit,
        cancelledMessage: String,
    ) {
        val export = prepared
        clearPrepared()
        if (destination == null) {
            state = state.copy(
                isBusy = false,
                statusMessage = cancelledMessage,
                errorMessage = null,
            )
            return
        }
        if (export == null) {
            state = state.copy(errorMessage = "The encrypted archive was not prepared. Start export again.")
            return
        }
        if (export.bytes.isEmpty()) {
            state = state.copy(errorMessage = "Android refused to write an empty Notrus archive.")
            return
        }
        viewModelScope.launch {
            state = state.copy(
                isBusy = true,
                errorMessage = null,
                statusMessage = "Writing encrypted Notrus archive...",
            )
            runCatching {
                withContext(Dispatchers.IO) {
                    applicationContext.contentResolver.openOutputStream(destination, "w")?.use { output ->
                        output.write(export.bytes)
                        output.flush()
                    } ?: error("The selected Android document could not be opened for writing.")
                }
                clearPassphrase()
                state = state.copy(
                    isBusy = false,
                    statusMessage = export.successMessage,
                    errorMessage = null,
                )
            }.onFailure { error ->
                state = state.copy(
                    isBusy = false,
                    errorMessage = error.message ?: "Android archive write failed.",
                )
            }
        }
    }

    fun importProfile(activity: FragmentActivity, source: Uri) {
        val passphrase = state.importPassphrase.trim()
        if (passphrase.length < 8) {
            state = state.copy(errorMessage = "Use the archive passphrase to import a profile onto Android.")
            return
        }

        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize importing this recovery archive onto Android.", maxAgeMs = 0L)) {
                return@launch
            }
            state = state.copy(
                isBusy = true,
                errorMessage = null,
                statusMessage = "Importing the encrypted recovery archive onto Android...",
            )
            runCatching {
                val bytes = applicationContext.contentResolver.openInputStream(source)?.use { input ->
                    input.readBytes()
                } ?: error("The selected recovery archive could not be opened on Android.")
                require(bytes.isNotEmpty()) { "The selected recovery archive is empty. Export it again from the source device." }
                val imported = RecoveryArchiveManager.importArchive(bytes, passphrase)
                val snapshot = imported.identity
                require(snapshot.id.isNotBlank() && snapshot.username.isNotBlank() && snapshot.displayName.isNotBlank()) {
                    "The recovery archive is missing required account fields."
                }
                val recoveryAuthority = RecoveryKeyManager.recoveryAuthorityFromRepresentation(snapshot.recoveryRepresentation)

                identityProvider.deleteIdentityAliases(snapshot.id)
                val currentDevice = deviceIdentityProvider.descriptor(applicationContext, appInstanceId)
                state = state.copy(currentDevice = currentDevice)

                val hardware = identityProvider.createIdentity(
                    userId = snapshot.id,
                    username = snapshot.username,
                    displayName = snapshot.displayName,
                )
                val standards = StandardsSignalClient.createIdentity()
                val rebuiltIdentity = LocalIdentity(
                    id = snapshot.id,
                    username = snapshot.username,
                    displayName = snapshot.displayName,
                    createdAt = snapshot.createdAt,
                    directoryCode = null,
                    storageMode = hardware.storageMode,
                    fingerprint = hardware.fingerprint,
                    recoveryFingerprint = recoveryAuthority.fingerprint,
                    recoveryPublicJwk = recoveryAuthority.publicJwk,
                    signingPublicJwk = hardware.signingPublicJwk,
                    encryptionPublicJwk = hardware.encryptionPublicJwk,
                    prekeyCreatedAt = hardware.prekeyCreatedAt,
                    prekeyFingerprint = hardware.prekeyFingerprint,
                    prekeyPublicJwk = hardware.prekeyPublicJwk,
                    prekeySignature = hardware.prekeySignature,
                    standardsSignalReady = true,
                    standardsMlsReady = false,
                    standardsSignalBundle = standards.bundle,
                    standardsSignalState = standards.state,
                )
                val unsignedRequest = AccountResetRequest(
                    createdAt = Instant.now().toString(),
                    device = currentDevice,
                    displayName = rebuiltIdentity.displayName,
                    encryptionPublicJwk = rebuiltIdentity.encryptionPublicJwk,
                    fingerprint = rebuiltIdentity.fingerprint,
                    mlsKeyPackage = null,
                    prekeyCreatedAt = rebuiltIdentity.prekeyCreatedAt,
                    prekeyFingerprint = rebuiltIdentity.prekeyFingerprint,
                    prekeyPublicJwk = rebuiltIdentity.prekeyPublicJwk,
                    prekeySignature = rebuiltIdentity.prekeySignature,
                    recoveryFingerprint = rebuiltIdentity.recoveryFingerprint,
                    recoveryPublicJwk = rebuiltIdentity.recoveryPublicJwk,
                    recoverySignature = "",
                    signalBundle = rebuiltIdentity.standardsSignalBundle,
                    signingPublicJwk = rebuiltIdentity.signingPublicJwk,
                    userId = rebuiltIdentity.id,
                    username = rebuiltIdentity.username,
                )
                val resetRequest = unsignedRequest.copy(
                    recoverySignature = RecoveryKeyManager.signAccountReset(unsignedRequest, snapshot.recoveryRepresentation),
                )
                val resetResponse = relayClient().resetAccount(resetRequest)
                updateRelaySession(resetResponse.session)

                val mergedIdentity = mergeRegisteredIdentity(rebuiltIdentity, resetResponse.user)
                persistStoredRecord(
                    StoredIdentityRecord(
                        identity = mergedIdentity,
                        recoveryRepresentation = snapshot.recoveryRepresentation,
                        savedContacts = emptyList(),
                        threadRecords = emptyMap(),
                    ),
                    makeActive = true,
                )
                state = state.copy(
                    currentIdentity = mergedIdentity,
                    currentDirectoryCode = mergedIdentity.directoryCode,
                    contacts = emptyList(),
                    directoryResults = emptyList(),
                    threads = emptyList(),
                    selectedThreadId = null,
                    draftText = "",
                    pendingAttachments = emptyList(),
                    importPassphrase = "",
                    statusMessage = when (imported) {
                        is com.notrus.android.model.ImportedRecoveryPayload.Transfer ->
                            "Imported ${mergedIdentity.displayName}'s ${imported.sourcePlatform} recovery archive onto Android."
                        is com.notrus.android.model.ImportedRecoveryPayload.Portable ->
                            "Imported ${mergedIdentity.displayName}'s portable recovery archive onto Android."
                    },
                    errorMessage = null,
                )
                registerAndSync(mergedIdentity)
            }.onFailure { error ->
                state = state.copy(
                    isBusy = false,
                    errorMessage = error.message ?: "Android import failed.",
                )
                refreshDeviceInventory(currentDevice = state.currentDevice)
            }
        }
    }

    fun prepareCurrentChatBackupExport(activity: FragmentActivity, onReady: (String) -> Unit) {
        val identity = state.currentIdentity ?: run {
            state = state.copy(errorMessage = "Choose a local Android profile before exporting chat history.")
            return
        }
        val passphrase = state.chatBackupPassphrase.trim()
        if (passphrase.length < 8) {
            state = state.copy(errorMessage = "Use a chat-backup passphrase with at least 8 characters.")
            return
        }

        viewModelScope.launch {
            try {
                if (!authorizeSensitiveOperation(activity, "Authorize exporting encrypted chat history from Android.", maxAgeMs = 0L)) {
                    return@launch
                }
                state = state.copy(
                    isBusy = true,
                    errorMessage = null,
                    statusMessage = "Encrypting Android chat backup...",
                )
                val archiveBytes = withContext(Dispatchers.IO) {
                    val record = currentStoredRecord(identity.id)
                        ?: error("The local Android profile record is missing from the encrypted vault.")
                    RecoveryArchiveManager.exportChatBackup(record, passphrase)
                }
                require(archiveBytes.isNotEmpty()) {
                    "Android refused to export an empty chat backup."
                }
                preparedChatBackupExport = PreparedAndroidArchiveExport(
                    bytes = archiveBytes,
                    displayName = identity.displayName,
                    successMessage = "Exported ${identity.displayName}'s encrypted Android chat backup.",
                )
                state = state.copy(
                    isBusy = false,
                    statusMessage = "Choose where to save ${identity.displayName}'s encrypted chat backup.",
                    errorMessage = null,
                )
                onReady(RecoveryArchiveManager.suggestedChatBackupFileName(identity.username))
            } catch (error: Throwable) {
                preparedChatBackupExport = null
                state = state.copy(
                    isBusy = false,
                    errorMessage = error.message ?: "Android chat backup export failed.",
                )
            }
        }
    }

    fun completePreparedChatBackupExport(destination: Uri?) {
        completePreparedExport(
            prepared = preparedChatBackupExport,
            destination = destination,
            clearPrepared = { preparedChatBackupExport = null },
            clearPassphrase = { state = state.copy(chatBackupPassphrase = "") },
            cancelledMessage = "Cancelled Android chat backup export before writing a file.",
        )
    }

    fun importChatBackup(activity: FragmentActivity, source: Uri) {
        val identity = state.currentIdentity ?: run {
            state = state.copy(errorMessage = "Recover or create the account before restoring chat history.")
            return
        }
        val passphrase = state.chatBackupImportPassphrase.trim()
        if (passphrase.length < 8) {
            state = state.copy(errorMessage = "Use the chat-backup passphrase to restore message history.")
            return
        }

        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize restoring encrypted chat history onto Android.", maxAgeMs = 0L)) {
                return@launch
            }
            state = state.copy(
                isBusy = true,
                errorMessage = null,
                statusMessage = "Restoring Android chat backup...",
            )
            runCatching {
                val bytes = applicationContext.contentResolver.openInputStream(source)?.use { input ->
                    input.readBytes()
                } ?: error("The selected chat backup could not be opened on Android.")
                require(bytes.isNotEmpty()) { "The selected chat backup is empty. Export it again from the source device." }
                val backup = RecoveryArchiveManager.importChatBackup(bytes, passphrase)
                require(backup.identity.id == identity.id) {
                    "This chat backup belongs to @${backup.identity.username}, not the active account."
                }
                val record = currentStoredRecord(identity.id)
                    ?: error("The local Android profile record is missing from the encrypted vault.")
                val restoredIdentity = SignalStateMergePolicy.restoredIdentityForChatBackup(
                    current = record.identity,
                    backup = backup.identity,
                )
                val restoredRecord = record.copy(
                    identity = restoredIdentity,
                    threadRecords = record.threadRecords + backup.threadRecords,
                )
                persistStoredRecord(restoredRecord, makeActive = true)
                state = state.copy(
                    isBusy = false,
                    chatBackupImportPassphrase = "",
                    statusMessage = "Restored ${backup.threadRecords.size} conversations from encrypted chat backup. Attachment blobs remain relay-backed unless separately available.",
                    errorMessage = null,
                )
                registerAndSync(restoredRecord.identity, presentation = SyncPresentation.Silent)
            }.onFailure { error ->
                state = state.copy(
                    isBusy = false,
                    errorMessage = error.message ?: "Android chat backup import failed.",
                )
            }
        }
    }

    fun switchProfile(identityId: String) {
        stopLiveEvents()
        val catalog = vaultStore.loadCatalog()
        val updatedCatalog = catalog.copy(activeIdentityId = identityId)
        vaultStore.saveCatalog(updatedCatalog)
        updateRelaySession(null)
        val current = updatedCatalog.identities.firstOrNull { it.identity.id == identityId }?.identity
        state = state.copy(
            currentIdentity = current,
            currentDirectoryCode = current?.directoryCode,
            selectedThreadId = null,
            draftText = "",
            pendingAttachments = emptyList(),
        )
        refreshDeviceInventory(catalog = updatedCatalog, currentDevice = state.currentDevice)
        if (current != null) {
            viewModelScope.launch {
                registerAndSync(current)
            }
        }
    }

    fun deleteProfile(activity: FragmentActivity, identityId: String) {
        val catalog = vaultStore.loadCatalog()
        val record = catalog.identities.firstOrNull { it.identity.id == identityId } ?: return

        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize deleting this local Android profile and its hardware aliases.", maxAgeMs = 0L)) {
                return@launch
            }

            state = state.copy(isBusy = true, errorMessage = null)
            runCatching {
                val deletingCurrentIdentity = state.currentIdentity?.id == identityId
                if (deletingCurrentIdentity) {
                    val activeIdentity = ensureRegisteredIdentity(record.identity)
                    val currentDeviceId = state.currentDevice?.id
                    runCatching {
                        relayClient().unregisterNotificationWakeup(
                            registrationId = currentDeviceId?.let {
                                NotrusNotificationPrefs.wakeupRegistrationId(applicationContext, it)
                            },
                        )
                    }
                    relayClient().deleteAccount()
                    updateRelaySession(null)
                    state = state.copy(
                        currentIdentity = activeIdentity,
                        currentDirectoryCode = activeIdentity.directoryCode,
                    )
                }
                identityProvider.deleteIdentityAliases(identityId)
                val remaining = catalog.identities.filterNot { it.identity.id == identityId }
                val nextActiveId = when {
                    catalog.activeIdentityId == identityId -> remaining.firstOrNull()?.identity?.id
                    else -> catalog.activeIdentityId?.takeIf { activeId -> remaining.any { it.identity.id == activeId } }
                }
                val updatedCatalog = catalog.copy(
                    version = maxOf(2, catalog.version),
                    activeIdentityId = nextActiveId,
                    identities = remaining,
                )
                vaultStore.saveCatalog(updatedCatalog)
                updateRelaySession(null)

                val nextIdentity = remaining.firstOrNull { it.identity.id == nextActiveId }?.identity
                if (nextIdentity == null) {
                    stopLiveEvents()
                    state = state.copy(
                        currentIdentity = null,
                        currentDirectoryCode = null,
                        profiles = emptyList(),
                        contacts = emptyList(),
                        directoryResults = emptyList(),
                        threads = emptyList(),
                        selectedThreadId = null,
                        draftText = "",
                        pendingAttachments = emptyList(),
                        linkedDeviceEvents = emptyList(),
                        linkedDevices = emptyList(),
                        relayHealth = null,
                        transparency = com.notrus.android.model.TransparencyVerificationResult.empty,
                        transparencyResetAvailable = false,
                        isBusy = false,
                        statusMessage = "Deleted ${record.identity.displayName}'s local Android profile.",
                    )
                    refreshDeviceInventory(catalog = updatedCatalog, currentDevice = state.currentDevice)
                } else {
                    state = state.copy(
                        currentIdentity = nextIdentity,
                        currentDirectoryCode = nextIdentity.directoryCode,
                        profiles = updatedCatalog.identities.map { it.identity },
                        selectedThreadId = null,
                        draftText = "",
                        pendingAttachments = emptyList(),
                    )
                    refreshDeviceInventory(catalog = updatedCatalog, currentDevice = state.currentDevice)
                    registerAndSync(nextIdentity)
                    state = state.copy(statusMessage = "Deleted ${record.identity.displayName}'s Android profile.")
                }
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = error.message)
                refreshDeviceInventory(currentDevice = state.currentDevice)
            }
        }
    }

    fun purgeStaleLocalAliases(activity: FragmentActivity) {
        val staleAliases = state.deviceInventory.hardwareAliases.filter { it.linkedProfileId == null }
        if (staleAliases.isEmpty()) {
            state = state.copy(
                statusMessage = "No stale Android Keystore aliases were found.",
                errorMessage = null,
            )
            return
        }

        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize deleting stale Android Keystore aliases.", maxAgeMs = 0L)) {
                return@launch
            }

            state = state.copy(isBusy = true, errorMessage = null)
            runCatching {
                staleAliases.forEach { alias ->
                    if (alias.alias.startsWith("notrus:device:")) {
                        deviceIdentityProvider.deleteAlias(alias.alias)
                    } else {
                        identityProvider.deleteAlias(alias.alias)
                    }
                }
                refreshDeviceInventory(currentDevice = state.currentDevice)
                state = state.copy(
                    isBusy = false,
                    statusMessage = "Removed ${staleAliases.size} stale Android Keystore alias${if (staleAliases.size == 1) "" else "es"}.",
                    errorMessage = null,
                )
            }.onFailure { error ->
                refreshDeviceInventory(currentDevice = state.currentDevice)
                state = state.copy(
                    isBusy = false,
                    errorMessage = error.message ?: "Android could not delete stale Keystore aliases.",
                )
            }
        }
    }

    fun refresh() {
        val identity = state.currentIdentity ?: return
        viewModelScope.launch {
            registerAndSync(identity)
        }
    }

    fun searchDirectory() {
        val identity = state.currentIdentity ?: return
        val query = state.directoryQuery.trim()
        val localMatches = localDirectoryMatches(query, identity.id)
        if (query.length < 3) {
            state = if (localMatches.isEmpty()) {
                state.copy(
                    directoryResults = emptyList(),
                    errorMessage = "Search by username or invite code needs at least 3 characters.",
                )
            } else {
                state.copy(
                    directoryResults = localMatches,
                    errorMessage = null,
                    statusMessage = "Showing local Android matches for that short search query.",
                )
            }
            return
        }

        viewModelScope.launch {
            state = state.copy(isBusy = true, errorMessage = null)
            runCatching {
                val activeIdentity = ensureRegisteredIdentity(identity)
                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Interactive)
                val results = mergeUsers(
                    localMatches,
                    relayClient().searchDirectory(query)
                        .filter { it.id != activeIdentity.id },
                )
                state = state.copy(
                    isBusy = false,
                    currentIdentity = activeIdentity,
                    currentDirectoryCode = activeIdentity.directoryCode,
                    directoryResults = results,
                    statusMessage = if (results.isEmpty()) {
                        "No relay users matched that username or invite code."
                    } else {
                        "Android directory lookup refreshed for username or invite code."
                    },
                )
            }.onFailure { error ->
                state = if (localMatches.isEmpty()) {
                    state.copy(isBusy = false, errorMessage = error.message)
                } else {
                    state.copy(
                        isBusy = false,
                        directoryResults = localMatches,
                        errorMessage = null,
                        statusMessage = "Relay lookup failed, so Android is showing local matches only.",
                    )
                }
            }
        }
    }

    fun saveContact(userId: String) {
        val identity = state.currentIdentity ?: return
        val user = resolveUser(userId) ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val savedContacts = mergeUsers(record.savedContacts, listOf(user))
        persistStoredRecord(record.copy(savedContacts = savedContacts))
        val contactTrustRecords = observeContactTrust(identity.id, user)
        state = state.copy(
            contacts = savedContacts,
            contactTrustRecords = contactTrustRecords,
            statusMessage = "Saved ${user.displayName} for secure direct messaging.",
            errorMessage = null,
        )
    }

    fun deleteContact(userId: String) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val user = resolveUser(userId) ?: record.savedContacts.firstOrNull { it.id == userId } ?: return
        val savedContacts = record.savedContacts.filterNot { it.id == userId }
        persistStoredRecord(record.copy(savedContacts = savedContacts))
        state = state.copy(
            contacts = savedContacts,
            directoryResults = state.directoryResults.filterNot { it.id == userId },
            statusMessage = "Removed ${user.displayName} from the local Android contact vault.",
            errorMessage = null,
        )
    }

    fun verifyContact(userId: String) {
        val identity = state.currentIdentity ?: return
        val record = contactTrustRecord(userId) ?: return
        val now = Instant.now().toString()
        val wasChanged = record.status == "changed"
        val updatedTrust = record.copy(
            lastVerifiedAt = now,
            status = "verified",
            trustedFingerprint = record.observedFingerprint,
            trustedPrekeyFingerprint = record.observedPrekeyFingerprint,
        )
        val trustRecords = upsertContactTrust(identity.id, updatedTrust)
        if (wasChanged) {
            val storedRecord = currentStoredRecord(identity.id)
            val currentSignalState = identity.standardsSignalState
            if (storedRecord != null && currentSignalState != null) {
                val resetSignalState = StandardsSignalClient.resetPeer(currentSignalState, userId)
                val refreshed = StandardsSignalClient.refreshBundle(resetSignalState)
                val updatedIdentity = identity.copy(
                    standardsSignalReady = true,
                    standardsSignalBundle = refreshed.bundle,
                    standardsSignalState = refreshed.state,
                )
                persistStoredRecord(
                    storedRecord.copy(
                        identity = updatedIdentity,
                    ),
                )
                state = state.copy(
                    currentIdentity = updatedIdentity,
                )
                viewModelScope.launch {
                    runCatching {
                        registerAndSync(
                            updatedIdentity,
                            preferredThreadId = state.selectedThreadId,
                            presentation = SyncPresentation.Silent,
                        )
                    }.onFailure { error ->
                        state = state.copy(
                            errorMessage = error.message ?: "Android verified the contact, but could not republish fresh secure-session keys.",
                        )
                    }
                }
            }
        }
        state = state.copy(
            contactTrustRecords = trustRecords,
            statusMessage = if (wasChanged) {
                "Verified ${record.displayName}'s new security number, kept local chat history, and republished fresh secure-session keys."
            } else {
                "Marked ${record.displayName}'s current security number as verified on Android."
            },
            errorMessage = null,
        )
    }

    fun blockContact(userId: String) {
        val identity = state.currentIdentity ?: return
        val record = contactTrustRecord(userId) ?: return
        val updatedTrust = record.copy(blockedAt = Instant.now().toString())
        state = state.copy(
            contactTrustRecords = upsertContactTrust(identity.id, updatedTrust),
            statusMessage = "Blocked ${record.displayName} on this Android device.",
            errorMessage = null,
        )
    }

    fun unblockContact(userId: String) {
        val identity = state.currentIdentity ?: return
        val record = contactTrustRecord(userId) ?: return
        val updatedTrust = record.copy(blockedAt = null)
        state = state.copy(
            contactTrustRecords = upsertContactTrust(identity.id, updatedTrust),
            statusMessage = "Unblocked ${record.displayName} on this Android device.",
            errorMessage = null,
        )
    }

    fun reportContact(userId: String) {
        val identity = state.currentIdentity ?: return
        val record = contactTrustRecord(userId) ?: return
        viewModelScope.launch {
            state = state.copy(isBusy = true, errorMessage = null, statusMessage = "Submitting abuse report to the relay...")
            runCatching {
                val relevantThread = state.threads.firstOrNull { thread ->
                    thread.participantIds.contains(identity.id) && thread.participantIds.contains(userId)
                }
                relayClient().reportAbuse(
                    reporterId = identity.id,
                    targetUserId = userId,
                    threadId = relevantThread?.id,
                    messageIds = relevantThread?.messages?.takeLast(10)?.map { it.id }.orEmpty(),
                    reason = "abuse-or-spam",
                )
                val updatedTrust = record.copy(lastReportedAt = Instant.now().toString())
                state = state.copy(
                    isBusy = false,
                    contactTrustRecords = upsertContactTrust(identity.id, updatedTrust),
                    statusMessage = "Reported ${record.displayName} to the relay operator.",
                    errorMessage = null,
                )
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = error.message ?: "Android could not submit that report.")
            }
        }
    }

    fun hideConversation(threadId: String) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val existing = record.threadRecords[threadId] ?: return
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId }
        val threadTitle = thread?.title?.ifBlank { "conversation" } ?: "conversation"
        val hiddenAt = Instant.now().toString()
        val archivedThread = thread?.copy(archived = true, muted = existing.mutedAt != null)
        persistStoredRecord(
            record.copy(
                threadRecords = record.threadRecords + mapOf(
                    threadId to existing.copy(hiddenAt = hiddenAt),
                ),
            ),
        )
        val hidingSelectedThread = state.selectedThreadId == threadId
        state = state.copy(
            threads = state.threads.filterNot { it.id == threadId },
            archivedThreads = if (archivedThread == null) {
                state.archivedThreads
            } else {
                (state.archivedThreads.filterNot { it.id == threadId } + archivedThread)
                    .sortedByDescending { it.lastActivityAt }
            },
            selectedThreadId = if (hidingSelectedThread) null else state.selectedThreadId,
            draftText = if (hidingSelectedThread) "" else state.draftText,
            pendingAttachments = if (hidingSelectedThread) emptyList() else state.pendingAttachments,
            statusMessage = "Archived ${threadTitle}. Message history and secure-session state were kept.",
            errorMessage = null,
        )
    }

    fun restoreConversation(threadId: String) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val existing = record.threadRecords[threadId] ?: return
        val thread = state.archivedThreads.firstOrNull { it.id == threadId }
        val threadTitle = thread?.title?.ifBlank { "conversation" } ?: "conversation"
        persistStoredRecord(
            record.copy(
                threadRecords = record.threadRecords + mapOf(
                    threadId to existing.copy(hiddenAt = null),
                ),
            ),
        )
        val restoredThread = thread?.copy(archived = false, muted = existing.mutedAt != null)
        state = state.copy(
            threads = if (restoredThread == null) {
                state.threads
            } else {
                (state.threads.filterNot { it.id == threadId } + restoredThread)
                    .sortedByDescending { it.lastActivityAt }
            },
            archivedThreads = state.archivedThreads.filterNot { it.id == threadId },
            selectedThreadId = threadId,
            pendingAttachments = emptyList(),
            statusMessage = "Restored ${threadTitle}.",
            errorMessage = null,
        )
    }

    fun toggleConversationMuted(threadId: String) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val existing = record.threadRecords[threadId] ?: return
        val mutedAt = if (existing.mutedAt == null) Instant.now().toString() else null
        persistStoredRecord(
            record.copy(
                threadRecords = record.threadRecords + mapOf(
                    threadId to existing.copy(mutedAt = mutedAt),
                ),
            ),
        )
        fun ConversationThread.updateMute(): ConversationThread =
            if (id == threadId) copy(muted = mutedAt != null) else this
        state = state.copy(
            threads = state.threads.map { it.updateMute() },
            archivedThreads = state.archivedThreads.map { it.updateMute() },
            statusMessage = if (mutedAt == null) "Unmuted conversation notifications." else "Muted conversation notifications.",
            errorMessage = null,
        )
    }

    fun deleteConversation(threadId: String) {
        deleteConversationHistory(threadId)
    }

    fun deleteConversationHistory(threadId: String) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val existing = record.threadRecords[threadId] ?: return
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId }
        val threadTitle = thread?.title?.ifBlank { "conversation" } ?: "conversation"
        val purgeAt = Instant.now().toString()
        val preservedCount = maxOf(existing.processedMessageCount, thread?.messageCount ?: existing.processedMessageCount)
        val preservedLastMessageId = thread?.messages?.lastOrNull()?.id ?: existing.lastProcessedMessageId
        persistStoredRecord(
            record.copy(
                threadRecords = record.threadRecords + mapOf(
                    threadId to existing.copy(
                        hiddenAt = null,
                        purgedAt = purgeAt,
                        messageCache = emptyMap(),
                        processedMessageCount = preservedCount,
                        lastProcessedMessageId = preservedLastMessageId,
                    ),
                ),
            ),
        )
        lastSentReadReceiptByThread.remove(threadId)
        val visibleThreads = state.threads.filterNot { it.id == threadId }
        val deletingSelectedThread = state.selectedThreadId == threadId
        state = state.copy(
            threads = visibleThreads,
            archivedThreads = state.archivedThreads.filterNot { it.id == threadId },
            selectedThreadId = if (deletingSelectedThread) null else state.selectedThreadId,
            draftText = if (deletingSelectedThread) "" else state.draftText,
            pendingAttachments = if (deletingSelectedThread) emptyList() else state.pendingAttachments,
            statusMessage = "Deleted local message history for ${threadTitle}. The secure session was kept, and new messages will reopen this chat.",
            errorMessage = null,
        )
    }

    fun resetConversationSession(threadId: String) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val existing = record.threadRecords[threadId] ?: return
        val remoteUserId = existing.signalPeerUserId
        val thread = state.threads.firstOrNull { it.id == threadId }
        val threadTitle = thread?.title?.ifBlank { "conversation" } ?: "conversation"
        val signalState = identity.standardsSignalState
        if (remoteUserId == null || signalState == null) {
            state = state.copy(errorMessage = "Only direct chats with local secure-message state can reset their secure session.")
            return
        }

        val resetState = StandardsSignalClient.resetPeer(signalState, remoteUserId)
        val refreshed = StandardsSignalClient.refreshBundle(resetState)
        val resetIdentity = identity.copy(
            standardsSignalReady = true,
            standardsSignalBundle = refreshed.bundle,
            standardsSignalState = refreshed.state,
        )
        persistStoredRecord(
            record.copy(
                identity = resetIdentity,
                threadRecords = record.threadRecords + mapOf(
                    threadId to existing.copy(protocol = DIRECT_PROTOCOL, signalPeerUserId = remoteUserId),
                ),
            ),
        )
        state = state.copy(
            currentIdentity = resetIdentity,
            statusMessage = "Reset the secure session for ${threadTitle}. Publishing a fresh pre-key bundle now.",
            errorMessage = null,
        )
        viewModelScope.launch {
            runCatching {
                registerAndSync(
                    resetIdentity,
                    preferredThreadId = threadId,
                    presentation = SyncPresentation.Silent,
                )
            }.onSuccess {
                state = state.copy(
                    statusMessage = "Reset and republished the secure session for ${threadTitle}. Existing local messages were kept.",
                    errorMessage = null,
                )
            }.onFailure { error ->
                state = state.copy(
                    errorMessage = error.message ?: "Android reset the local secure session, but could not publish the fresh pre-key bundle.",
                )
            }
        }
    }

    fun deleteMessageLocally(threadId: String, messageId: String) {
        val identity = state.currentIdentity ?: return
        val storedRecord = currentStoredRecord(identity.id) ?: return
        val thread = state.threads.firstOrNull { it.id == threadId } ?: return
        val existingRecord = storedRecord.threadRecords[threadId] ?: ConversationThreadRecord(protocol = thread.protocol)
        val cached = existingRecord.messageCache[messageId]
        val updatedThreadRecord = existingRecord.copy(
            messageCache = existingRecord.messageCache + (
                messageId to CachedMessageState(
                    attachments = cached?.attachments ?: emptyList(),
                    body = cached?.body.orEmpty(),
                    editedAt = cached?.editedAt,
                    hidden = true,
                    status = cached?.status ?: "deleted-local",
                )
            ),
        )
        persistStoredRecord(
            storedRecord.copy(
                threadRecords = storedRecord.threadRecords + mapOf(threadId to updatedThreadRecord),
            ),
        )
        state = state.copy(
            threads = state.threads.map { existingThread ->
                if (existingThread.id == threadId) {
                    existingThread.copy(messages = existingThread.messages.filterNot { it.id == messageId })
                } else {
                    existingThread
                }
            },
            statusMessage = "Deleted one local Android message.",
            errorMessage = null,
        )
    }

    fun editMessage(activity: FragmentActivity, threadId: String, messageId: String, newBody: String) {
        val identity = state.currentIdentity ?: return
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId } ?: return
        val message = thread.messages.firstOrNull { it.id == messageId } ?: return
        val trimmedBody = newBody.trim()
        if (message.senderId != identity.id || trimmedBody.isBlank()) {
            state = state.copy(errorMessage = "Only your own non-empty Notrus messages can be edited.")
            return
        }
        when (thread.protocol) {
            DIRECT_PROTOCOL -> {
                val remoteUser = thread.participants.firstOrNull { it.id != identity.id }
                if (remoteUser == null) {
                    state = state.copy(errorMessage = "This direct conversation is missing its remote participant.")
                    return
                }
                editDirectMessage(activity, identity, thread, remoteUser, messageId, trimmedBody)
            }

            GROUP_PROTOCOL -> {
                val recipients = thread.participants.filter { it.id != identity.id }
                if (recipients.isEmpty()) {
                    state = state.copy(errorMessage = "This group has no remote recipients to receive the edit.")
                    return
                }
                editGroupMessage(activity, identity, thread, recipients, messageId, trimmedBody)
            }

            else -> state = state.copy(errorMessage = "This protocol does not support message edits on Android yet.")
        }
    }

    fun deleteMessageForEveryone(activity: FragmentActivity, threadId: String, messageId: String) {
        val identity = state.currentIdentity ?: return
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == threadId } ?: return
        val message = thread.messages.firstOrNull { it.id == messageId } ?: return
        if (message.senderId != identity.id) {
            state = state.copy(errorMessage = "Only your own messages can be deleted for everyone.")
            return
        }
        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize deleting this message for everyone.")) {
                return@launch
            }
            state = state.copy(isBusy = true, errorMessage = null, statusMessage = "Deleting message for everyone...")
            runCatching {
                val mailboxHandle = thread.mailboxHandle
                    ?: error("This conversation is missing its current mailbox handle. Sync once, then try again.")
                val deliveryCapability = thread.deliveryCapability
                    ?: error("This conversation is missing its current delivery capability. Sync once, then try again.")
                relayClient().deleteMessageForEveryone(
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    messageId = messageId,
                    deletedAt = Instant.now().toString(),
                )
                val storedRecord = currentStoredRecord(identity.id)
                    ?: error("The local Android profile record is missing.")
                val existingRecord = storedRecord.threadRecords[threadId] ?: ConversationThreadRecord(protocol = thread.protocol)
                val updatedRecord = existingRecord.copy(
                    messageCache = existingRecord.messageCache + (
                        messageId to CachedMessageState(
                            attachments = emptyList(),
                            body = "Message deleted",
                            hidden = existingRecord.messageCache[messageId]?.hidden ?: false,
                            status = "deleted-everyone",
                        )
                    ),
                )
                persistStoredRecord(
                    storedRecord.copy(
                        threadRecords = storedRecord.threadRecords + mapOf(threadId to updatedRecord),
                    ),
                )
                state = state.copy(isBusy = false, statusMessage = "Deleted message for everyone.", errorMessage = null)
                registerAndSync(identity, preferredThreadId = threadId, presentation = SyncPresentation.Silent)
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = error.message ?: "Could not delete that message for everyone.")
            }
        }
    }

    fun openDirectChat(activity: FragmentActivity, userId: String) {
        val identity = state.currentIdentity ?: return
        val user = resolveUser(userId)
        if (user == null) {
            state = state.copy(errorMessage = "That contact is not available in the local directory cache yet.")
            return
        }
        if (!state.transparency.chainValid) {
            if (state.transparencyResetAvailable) {
                resetTransparencyTrust()
                return
            }
            state = state.copy(errorMessage = transparencyBlockMessage("before starting a new secure chat on Android"))
            return
        }
        if (user.signalBundle == null) {
            state = state.copy(errorMessage = "${user.displayName} has not published a current secure-message bundle yet.")
            return
        }
        contactTrustRecord(user.id)?.let { trust ->
            when {
                trust.blockedAt != null -> {
                    state = state.copy(errorMessage = "${user.displayName} is blocked on this Android device. Unblock the contact in Security before messaging.")
                    return
                }

                trust.status == "changed" -> {
                    state = state.copy(errorMessage = "${user.displayName}'s security number changed. Verify the contact in Security before starting another chat.")
                    return
                }
            }
        }

        val existingThread = state.threads.firstOrNull { thread ->
            thread.protocol == DIRECT_PROTOCOL &&
                thread.participantIds.toSet() == setOf(identity.id, user.id)
        }
        if (existingThread != null) {
            saveContact(user.id)
            state = state.copy(
                selectedThreadId = existingThread.id,
                pendingAttachments = emptyList(),
                statusMessage = "Opened secure direct chat with ${user.displayName}.",
                errorMessage = null,
            )
            return
        }

        val archivedThread = state.archivedThreads.firstOrNull { thread ->
            thread.protocol == DIRECT_PROTOCOL &&
                thread.participantIds.toSet() == setOf(identity.id, user.id)
        }
        if (archivedThread != null) {
            saveContact(user.id)
            restoreConversation(archivedThread.id)
            state = state.copy(
                statusMessage = "Restored archived secure direct chat with ${user.displayName}.",
                errorMessage = null,
            )
            return
        }

        val storedRecord = currentStoredRecord(identity.id)
        val hiddenDirectThreadId = storedRecord?.threadRecords
            ?.entries
            ?.firstOrNull { (_, threadRecord) ->
                threadRecord.protocol == DIRECT_PROTOCOL &&
                    threadRecord.signalPeerUserId == user.id &&
                    (MessageCachePolicy.isArchived(threadRecord) || MessageCachePolicy.isLocallyDeleted(threadRecord))
            }
            ?.key
        if (storedRecord != null && hiddenDirectThreadId != null) {
            val threadRecord = requireNotNull(storedRecord.threadRecords[hiddenDirectThreadId])
            persistStoredRecord(
                storedRecord.copy(
                    threadRecords = storedRecord.threadRecords + mapOf(
                        hiddenDirectThreadId to threadRecord.copy(hiddenAt = null),
                    ),
                ),
            )
            saveContact(user.id)
            viewModelScope.launch {
                state = state.copy(
                    selectedThreadId = hiddenDirectThreadId,
                    pendingAttachments = emptyList(),
                    statusMessage = "Reopening secure direct chat with ${user.displayName}...",
                    errorMessage = null,
                )
                registerAndSync(
                    identity,
                    preferredThreadId = hiddenDirectThreadId,
                    presentation = SyncPresentation.Silent,
                )
                state = state.copy(
                    selectedThreadId = hiddenDirectThreadId,
                    pendingAttachments = emptyList(),
                    statusMessage = "Reopened secure direct chat with ${user.displayName}.",
                    errorMessage = null,
                )
            }
            return
        }

        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize establishing or reopening a direct secure chat session on this Android device.")) {
                return@launch
            }
            state = state.copy(isBusy = true, errorMessage = null, statusMessage = "Creating a direct secure chat with ${user.displayName}...")
            runCatching {
                var activeIdentity = ensureRegisteredIdentity(identity)
                val routingUser = ensureRoutingUser(activeIdentity, user)
                activeIdentity = routingUser.first
                val resolvedUser = routingUser.second
                saveResolvedContact(resolvedUser)
                activeIdentity = resetSignalPeerForFreshDirectChat(activeIdentity, resolvedUser.id)
                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Interactive)
                val threadId = relayClient().createDirectThread(requireNotNull(resolvedUser.contactHandle))
                registerAndSync(activeIdentity, preferredThreadId = threadId)
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = error.message)
            }
        }
    }

    fun sendSelectedMessage(activity: FragmentActivity) {
        val identity = state.currentIdentity ?: return
        val thread = state.selectedThread ?: return
        val body = state.draftText.trim()
        val pendingAttachments = state.pendingAttachments

        if (body.isEmpty() && pendingAttachments.isEmpty()) {
            state = state.copy(errorMessage = "Type a message or attach a file before sending.")
            return
        }
        if (!state.transparency.chainValid) {
            if (state.transparencyResetAvailable) {
                resetTransparencyTrust()
                return
            }
            state = state.copy(errorMessage = transparencyBlockMessage("before Android sends more ciphertext"))
            return
        }
        if (!thread.supported) {
            state = state.copy(errorMessage = thread.warning ?: "This thread is not writable on Android yet.")
            return
        }
        val blockedParticipant = thread.participants.firstOrNull { user ->
            user.id != identity.id && contactTrustRecord(user.id)?.blockedAt != null
        }
        if (blockedParticipant != null) {
            state = state.copy(errorMessage = "${blockedParticipant.displayName} is blocked on this Android device. Unblock them in Security before sending.")
            return
        }
        val changedParticipant = thread.participants.firstOrNull { user ->
            user.id != identity.id && contactTrustRecord(user.id)?.status == "changed"
        }
        if (changedParticipant != null) {
            state = state.copy(errorMessage = "${changedParticipant.displayName}'s security number changed. Verify the contact in Security before sending.")
            return
        }

        when (thread.protocol) {
            DIRECT_PROTOCOL -> {
                val remoteUser = thread.participants.firstOrNull { it.id != identity.id }
                if (remoteUser == null || remoteUser.signalBundle == null) {
                    state = state.copy(errorMessage = "The remote secure-message bundle is missing for this thread.")
                    return
                }
                sendDirectSelectedMessage(
                    activity = activity,
                    body = body,
                    identity = identity,
                    pendingAttachments = pendingAttachments,
                    remoteUser = remoteUser,
                    thread = thread,
                )
            }

            GROUP_PROTOCOL -> {
                val remoteParticipants = thread.participants
                    .asSequence()
                    .filter { it.id != identity.id }
                    .distinctBy { it.id }
                    .toList()
                if (remoteParticipants.size < 2) {
                    state = state.copy(errorMessage = "Android group send requires at least two remote participants.")
                    return
                }
                val missingSignal = remoteParticipants.firstOrNull { it.signalBundle == null }
                if (missingSignal != null) {
                    state = state.copy(errorMessage = "${missingSignal.displayName} is missing a secure-message bundle for Android group fanout.")
                    return
                }
                sendGroupSelectedMessage(
                    activity = activity,
                    body = body,
                    identity = identity,
                    pendingAttachments = pendingAttachments,
                    remoteParticipants = remoteParticipants,
                    thread = thread,
                )
            }

            else -> {
                state = state.copy(errorMessage = "Android cannot send this protocol yet.")
            }
        }
    }

    private fun sendDirectSelectedMessage(
        activity: FragmentActivity,
        body: String,
        identity: LocalIdentity,
        pendingAttachments: List<LocalAttachmentDraft>,
        remoteUser: RelayUser,
        thread: ConversationThread,
    ) {
        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize sending ciphertext from this Android device.")) {
                return@launch
            }
            state = state.copy(
                draftText = if (state.selectedThreadId == thread.id) "" else state.draftText,
                pendingAttachments = if (state.selectedThreadId == thread.id) emptyList() else state.pendingAttachments,
                errorMessage = null,
                statusMessage = if (pendingAttachments.isEmpty()) {
                    "Sending encrypted message from Android..."
                } else {
                    "Sending encrypted message. Attachment transfer will continue in the background."
                },
            )
            var attachmentChunkUploads: List<PendingAttachmentChunkUpload> = emptyList()
            runCatching {
                val updatedIdentity = sendMutex.withLock {
                val sendIdentity = state.currentIdentity?.takeIf { it.id == identity.id } ?: identity
                val mailboxHandle = thread.mailboxHandle
                    ?: error("This Android conversation is missing its current mailbox handle. Sync once, then send again.")
                val deliveryCapability = thread.deliveryCapability
                    ?: error("This Android conversation is missing its current delivery capability. Sync once, then send again.")
                val preparedAttachments = uploadPendingAttachments(
                    identity = sendIdentity,
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    pendingAttachments = pendingAttachments,
                    threadId = thread.id,
                )
                attachmentChunkUploads = preparedAttachments.backgroundChunks
                val attachmentReferences = preparedAttachments.references
                val sendMailboxHandle = preparedAttachments.finalMailboxHandle ?: mailboxHandle
                val sendDeliveryCapability = preparedAttachments.finalDeliveryCapability ?: deliveryCapability
                val activeIdentity = state.currentIdentity?.takeIf { it.id == sendIdentity.id } ?: sendIdentity
                val signalState = activeIdentity.standardsSignalState
                    ?: error("This Android profile does not have local secure-message state.")
                val standardsPayload = encodeStandardsPayload(
                    StandardsMessagePayload(
                        attachments = attachmentReferences,
                        text = body,
                    )
                )
                val sealed = StandardsSignalClient.encrypt(
                    state = signalState,
                    localUserId = activeIdentity.id,
                    plaintext = standardsPayload,
                    remoteBundle = requireNotNull(remoteUser.signalBundle),
                    remoteUserId = remoteUser.id,
                )
                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                val messageId = relayClient().postSignalMessage(
                    mailboxHandle = sendMailboxHandle,
                    deliveryCapability = sendDeliveryCapability,
                    messageKind = sealed.messageKind,
                    wireMessage = sealed.wireMessage,
                )
                val refreshed = StandardsSignalClient.refreshBundle(sealed.state)
                val refreshedIdentity = activeIdentity.copy(
                    standardsSignalReady = true,
                    standardsSignalBundle = refreshed.bundle,
                    standardsSignalState = refreshed.state,
                )
                val currentRecord = currentStoredRecord(activeIdentity.id)
                    ?: error("The local Android profile record is missing.")
                val threadRecord = currentRecord.threadRecords[thread.id]
                    ?: ConversationThreadRecord(protocol = DIRECT_PROTOCOL, signalPeerUserId = remoteUser.id)
                val updatedThreadRecord = threadRecord.copy(
                    protocol = DIRECT_PROTOCOL,
                    signalPeerUserId = remoteUser.id,
                    messageCache = threadRecord.messageCache + (
                        messageId to MessageCachePolicy.mergeCachedStates(
                            threadRecord.messageCache[messageId],
                            CachedMessageState(
                                attachments = attachmentReferences,
                                body = body,
                                relayCreatedAt = Instant.now().toString(),
                                relayMessageKind = sealed.messageKind,
                                    relaySenderId = activeIdentity.id,
                                relayWireMessage = sealed.wireMessage,
                                status = "ok",
                            ),
                        )
                    ),
                )
                persistStoredRecord(
                    currentRecord.copy(
                        identity = refreshedIdentity,
                        threadRecords = currentRecord.threadRecords + mapOf(thread.id to updatedThreadRecord),
                    ),
                )
                state = state.copy(
                    currentIdentity = refreshedIdentity,
                    statusMessage = if (attachmentChunkUploads.isEmpty()) {
                        "Encrypted message sent from Android."
                    } else {
                        "Encrypted message sent. Uploading attachment chunks in the background."
                    },
                )
                refreshedIdentity
                }
                launchAttachmentChunkUploads(attachmentChunkUploads)
                registerAndSync(updatedIdentity, preferredThreadId = thread.id, presentation = SyncPresentation.Silent)
            }.onFailure { error ->
                state = state.copy(errorMessage = normalizeSignalSendFailure(error))
            }
        }
    }

    private fun sendGroupSelectedMessage(
        activity: FragmentActivity,
        body: String,
        identity: LocalIdentity,
        pendingAttachments: List<LocalAttachmentDraft>,
        remoteParticipants: List<RelayUser>,
        thread: ConversationThread,
    ) {
        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize sending group ciphertext from this Android device.")) {
                return@launch
            }
            state = state.copy(
                draftText = if (state.selectedThreadId == thread.id) "" else state.draftText,
                pendingAttachments = if (state.selectedThreadId == thread.id) emptyList() else state.pendingAttachments,
                errorMessage = null,
                statusMessage = if (pendingAttachments.isEmpty()) {
                    "Sending encrypted group message from Android..."
                } else {
                    "Sending encrypted group message. Attachment transfer will continue in the background."
                },
            )
            var attachmentChunkUploads: List<PendingAttachmentChunkUpload> = emptyList()
            runCatching {
                val updatedIdentity = sendMutex.withLock {
                val sendIdentity = state.currentIdentity?.takeIf { it.id == identity.id } ?: identity
                val mailboxHandle = thread.mailboxHandle
                    ?: error("This Android group is missing its current mailbox handle. Sync once, then send again.")
                val deliveryCapability = thread.deliveryCapability
                    ?: error("This Android group is missing its current delivery capability. Sync once, then send again.")

                val preparedAttachments = uploadPendingAttachments(
                    identity = sendIdentity,
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    pendingAttachments = pendingAttachments,
                    threadId = thread.id,
                )
                attachmentChunkUploads = preparedAttachments.backgroundChunks
                val attachmentReferences = preparedAttachments.references
                val sendMailboxHandle = preparedAttachments.finalMailboxHandle ?: mailboxHandle
                val sendDeliveryCapability = preparedAttachments.finalDeliveryCapability ?: deliveryCapability
                val activeIdentity = state.currentIdentity?.takeIf { it.id == sendIdentity.id } ?: sendIdentity
                var signalState = activeIdentity.standardsSignalState
                    ?: error("This Android profile does not have local secure-message state.")
                val encodedPayload = encodeStandardsPayload(
                    StandardsMessagePayload(
                        attachments = attachmentReferences,
                        text = body,
                    )
                )

                val recipientEnvelopes = buildList {
                    for (participant in remoteParticipants.sortedBy { it.id }) {
                        val sealed = StandardsSignalClient.encrypt(
                            state = signalState,
                            localUserId = activeIdentity.id,
                            plaintext = encodedPayload,
                            remoteBundle = requireNotNull(participant.signalBundle),
                            remoteUserId = participant.id,
                        )
                        signalState = sealed.state
                        add(
                            MlsFanoutRecipientEnvelope(
                                messageKind = sealed.messageKind,
                                toUserId = participant.id,
                                wireMessage = sealed.wireMessage,
                            ),
                        )
                    }
                }

                val fanoutWire = encodeMlsFanoutEnvelope(
                    MlsFanoutEnvelope(
                        format = MLS_FANOUT_FORMAT,
                        senderId = activeIdentity.id,
                        version = 1,
                        recipients = recipientEnvelopes,
                    ),
                )

                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                val messageId = relayClient().postMlsMessage(
                    mailboxHandle = sendMailboxHandle,
                    deliveryCapability = sendDeliveryCapability,
                    wireMessage = fanoutWire,
                )

                val refreshed = StandardsSignalClient.refreshBundle(signalState)
                val refreshedIdentity = activeIdentity.copy(
                    standardsSignalReady = true,
                    standardsSignalBundle = refreshed.bundle,
                    standardsSignalState = refreshed.state,
                )
                val currentRecord = currentStoredRecord(activeIdentity.id)
                    ?: error("The local Android profile record is missing.")
                val threadRecord = currentRecord.threadRecords[thread.id]
                    ?: ConversationThreadRecord(protocol = GROUP_PROTOCOL)
                val updatedThreadRecord = threadRecord.copy(
                    protocol = GROUP_PROTOCOL,
                    signalPeerUserId = null,
                    messageCache = threadRecord.messageCache + (
                        messageId to MessageCachePolicy.mergeCachedStates(
                            threadRecord.messageCache[messageId],
                            CachedMessageState(
                                attachments = attachmentReferences,
                                body = body,
                                relayCreatedAt = Instant.now().toString(),
                                relayMessageKind = "mls-application",
                                relaySenderId = activeIdentity.id,
                                relayWireMessage = fanoutWire,
                                status = "ok",
                            ),
                        )
                    ),
                )
                persistStoredRecord(
                    currentRecord.copy(
                        identity = refreshedIdentity,
                        threadRecords = currentRecord.threadRecords + mapOf(thread.id to updatedThreadRecord),
                    ),
                )
                state = state.copy(
                    currentIdentity = refreshedIdentity,
                    statusMessage = if (attachmentChunkUploads.isEmpty()) {
                        "Encrypted group message sent from Android."
                    } else {
                        "Encrypted group message sent. Uploading attachment chunks in the background."
                    },
                )
                refreshedIdentity
                }
                launchAttachmentChunkUploads(attachmentChunkUploads)
                registerAndSync(updatedIdentity, preferredThreadId = thread.id, presentation = SyncPresentation.Silent)
            }.onFailure { error ->
                state = state.copy(errorMessage = normalizeSignalSendFailure(error))
            }
        }
    }

    private fun editDirectMessage(
        activity: FragmentActivity,
        identity: LocalIdentity,
        thread: ConversationThread,
        remoteUser: RelayUser,
        targetMessageId: String,
        body: String,
    ) {
        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize editing this encrypted message.")) {
                return@launch
            }
            state = state.copy(isBusy = true, errorMessage = null, statusMessage = "Encrypting message edit...")
            runCatching {
                val signalState = identity.standardsSignalState
                    ?: error("This Android profile does not have local secure-message state.")
                val mailboxHandle = thread.mailboxHandle
                    ?: error("This conversation is missing its current mailbox handle. Sync once, then edit again.")
                val deliveryCapability = thread.deliveryCapability
                    ?: error("This conversation is missing its current delivery capability. Sync once, then edit again.")
                val encodedPayload = encodeStandardsPayload(
                    StandardsMessagePayload(
                        attachments = emptyList(),
                        text = body,
                    ),
                )
                val sealed = StandardsSignalClient.encrypt(
                    state = signalState,
                    localUserId = identity.id,
                    plaintext = encodedPayload,
                    remoteBundle = requireNotNull(remoteUser.signalBundle),
                    remoteUserId = remoteUser.id,
                )
                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                val editMessageId = relayClient().postSignalMessageEdit(
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    targetMessageId = targetMessageId,
                    messageKind = sealed.messageKind,
                    wireMessage = sealed.wireMessage,
                )
                val refreshed = StandardsSignalClient.refreshBundle(sealed.state)
                val updatedIdentity = identity.copy(
                    standardsSignalReady = true,
                    standardsSignalBundle = refreshed.bundle,
                    standardsSignalState = refreshed.state,
                )
                cacheLocalMessageEdit(
                    identity = updatedIdentity,
                    thread = thread,
                    targetMessageId = targetMessageId,
                    editMessageId = editMessageId,
                    body = body,
                    protocol = DIRECT_PROTOCOL,
                    remoteUserId = remoteUser.id,
                )
                state = state.copy(currentIdentity = updatedIdentity, isBusy = false, statusMessage = "Edited message.", errorMessage = null)
                registerAndSync(updatedIdentity, preferredThreadId = thread.id, presentation = SyncPresentation.Silent)
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = normalizeSignalSendFailure(error))
            }
        }
    }

    private fun editGroupMessage(
        activity: FragmentActivity,
        identity: LocalIdentity,
        thread: ConversationThread,
        remoteParticipants: List<RelayUser>,
        targetMessageId: String,
        body: String,
    ) {
        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize editing this encrypted group message.")) {
                return@launch
            }
            state = state.copy(isBusy = true, errorMessage = null, statusMessage = "Encrypting group message edit...")
            runCatching {
                var signalState = identity.standardsSignalState
                    ?: error("This Android profile does not have local secure-message state.")
                val mailboxHandle = thread.mailboxHandle
                    ?: error("This Android group is missing its current mailbox handle. Sync once, then edit again.")
                val deliveryCapability = thread.deliveryCapability
                    ?: error("This Android group is missing its current delivery capability. Sync once, then edit again.")
                val encodedPayload = encodeStandardsPayload(
                    StandardsMessagePayload(
                        attachments = emptyList(),
                        text = body,
                    ),
                )
                val recipientEnvelopes = buildList {
                    for (participant in remoteParticipants.sortedBy { it.id }) {
                        val sealed = StandardsSignalClient.encrypt(
                            state = signalState,
                            localUserId = identity.id,
                            plaintext = encodedPayload,
                            remoteBundle = requireNotNull(participant.signalBundle),
                            remoteUserId = participant.id,
                        )
                        signalState = sealed.state
                        add(
                            MlsFanoutRecipientEnvelope(
                                messageKind = sealed.messageKind,
                                toUserId = participant.id,
                                wireMessage = sealed.wireMessage,
                            ),
                        )
                    }
                }
                val fanoutWire = encodeMlsFanoutEnvelope(
                    MlsFanoutEnvelope(
                        format = MLS_FANOUT_FORMAT,
                        senderId = identity.id,
                        version = 1,
                        recipients = recipientEnvelopes,
                    ),
                )
                applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                val editMessageId = relayClient().postMlsMessageEdit(
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    targetMessageId = targetMessageId,
                    wireMessage = fanoutWire,
                )
                val refreshed = StandardsSignalClient.refreshBundle(signalState)
                val updatedIdentity = identity.copy(
                    standardsSignalReady = true,
                    standardsSignalBundle = refreshed.bundle,
                    standardsSignalState = refreshed.state,
                )
                cacheLocalMessageEdit(
                    identity = updatedIdentity,
                    thread = thread,
                    targetMessageId = targetMessageId,
                    editMessageId = editMessageId,
                    body = body,
                    protocol = GROUP_PROTOCOL,
                    remoteUserId = null,
                )
                state = state.copy(currentIdentity = updatedIdentity, isBusy = false, statusMessage = "Edited group message.", errorMessage = null)
                registerAndSync(updatedIdentity, preferredThreadId = thread.id, presentation = SyncPresentation.Silent)
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = normalizeSignalSendFailure(error))
            }
        }
    }

    private fun cacheLocalMessageEdit(
        identity: LocalIdentity,
        thread: ConversationThread,
        targetMessageId: String,
        editMessageId: String,
        body: String,
        protocol: String,
        remoteUserId: String?,
    ) {
        val currentRecord = currentStoredRecord(identity.id)
            ?: error("The local Android profile record is missing.")
        val threadRecord = currentRecord.threadRecords[thread.id]
            ?: ConversationThreadRecord(protocol = protocol, signalPeerUserId = remoteUserId)
        val editedAt = Instant.now().toString()
        val updatedThreadRecord = threadRecord.copy(
            protocol = protocol,
            signalPeerUserId = remoteUserId,
            messageCache = threadRecord.messageCache +
                (
                    targetMessageId to MessageCachePolicy.mergeCachedStates(
                        threadRecord.messageCache[targetMessageId],
                        CachedMessageState(
                            attachments = emptyList(),
                            body = body,
                            editedAt = editedAt,
                            hidden = threadRecord.messageCache[targetMessageId]?.hidden ?: false,
                            status = "ok",
                        ),
                    )
                ) +
                (
                    editMessageId to CachedMessageState(
                        body = "",
                        hidden = true,
                        status = "ok",
                    )
                ),
        )
        persistStoredRecord(
            currentRecord.copy(
                identity = identity,
                threadRecords = currentRecord.threadRecords + mapOf(thread.id to updatedThreadRecord),
            ),
        )
    }

    private suspend fun uploadPendingAttachments(
        identity: LocalIdentity,
        mailboxHandle: String,
        deliveryCapability: String,
        pendingAttachments: List<LocalAttachmentDraft>,
        threadId: String,
    ): PreparedAttachmentUploads {
        if (pendingAttachments.isEmpty()) {
            return PreparedAttachmentUploads()
        }
        val references = mutableListOf<SecureAttachmentReference>()
        val backgroundChunks = mutableListOf<PendingAttachmentChunkUpload>()
        var currentMailboxHandle = mailboxHandle
        var currentDeliveryCapability = deliveryCapability
        for (draft in pendingAttachments) {
                if (draft.byteLength in 1..AttachmentCrypto.LegacyInlineMaxPlaintextBytes) {
                    val plaintext = withContext(Dispatchers.IO) {
                        readAttachmentBytes(
                            uri = Uri.parse(draft.uri),
                            expectedName = draft.fileName,
                            maxBytes = AttachmentCrypto.LegacyInlineMaxPlaintextBytes,
                        )
                    }
                    val sealedAttachment = AttachmentCrypto.sealAttachment(
                        data = plaintext,
                        fileName = draft.fileName,
                        mediaType = draft.mediaType,
                        senderId = identity.id,
                        threadId = threadId,
                    )
                    applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                    val refreshedRoute = uploadAttachmentManifestWithRefresh(
                        threadId = threadId,
                        mailboxHandle = currentMailboxHandle,
                        deliveryCapability = currentDeliveryCapability,
                        attachment = sealedAttachment.request,
                    )
                    currentMailboxHandle = refreshedRoute.first
                    currentDeliveryCapability = refreshedRoute.second
                    references += sealedAttachment.reference
                    continue
                }

                val tempDirectory = File(
                    applicationContext.cacheDir,
                    "notrus-attachment-chunks/${UUID.randomUUID().toString().lowercase()}",
                )
                try {
                    val sealedAttachment = withContext(Dispatchers.IO) {
                        applicationContext.contentResolver.openInputStream(Uri.parse(draft.uri))?.use { input ->
                            AttachmentCrypto.sealAttachmentToChunkFiles(
                                input = input,
                                declaredByteLength = draft.byteLength.takeIf { it > 0 }?.toLong(),
                                outputDirectory = tempDirectory,
                                fileName = draft.fileName,
                                mediaType = draft.mediaType,
                                senderId = identity.id,
                                threadId = threadId,
                            )
                        } ?: error("Android could not open ${draft.fileName}.")
                    }
                    applyPrivacyDelayIfEnabled(PrivacyDelayKind.Delivery)
                    val refreshedRoute = uploadAttachmentManifestWithRefresh(
                        threadId = threadId,
                        mailboxHandle = currentMailboxHandle,
                        deliveryCapability = currentDeliveryCapability,
                        attachment = sealedAttachment.request,
                    )
                    currentMailboxHandle = refreshedRoute.first
                    currentDeliveryCapability = refreshedRoute.second
                    references += sealedAttachment.reference
                    backgroundChunks += PendingAttachmentChunkUpload(
                        attachmentId = sealedAttachment.reference.id,
                        chunkFiles = sealedAttachment.chunkFiles.sortedBy { it.descriptor.index },
                        initialDeliveryCapability = currentDeliveryCapability,
                        initialMailboxHandle = currentMailboxHandle,
                        tempDirectory = tempDirectory,
                        threadId = threadId,
                    )
                } catch (error: Throwable) {
                    tempDirectory.deleteRecursively()
                    val message = error.message.orEmpty()
                    if (message.contains("Encrypted attachments must include", ignoreCase = true)) {
                        throw IllegalStateException(
                            "This relay is still running the old attachment API. Restart/update the relay before sending attachments above ${AttachmentCrypto.LegacyInlineMaxPlaintextBytes / (1024 * 1024)} MB.",
                            error,
                        )
                    }
                    throw error
                }
            }
        return PreparedAttachmentUploads(
            backgroundChunks = backgroundChunks,
            finalDeliveryCapability = currentDeliveryCapability,
            finalMailboxHandle = currentMailboxHandle,
            references = references,
        )
    }

    private suspend fun uploadAttachmentManifestWithRefresh(
        threadId: String,
        mailboxHandle: String,
        deliveryCapability: String,
        attachment: AttachmentUploadRequest,
    ): Pair<String, String> {
        var refreshedRoute: Pair<String, String>? = null
        runCatching {
            relayClient().uploadAttachment(
                mailboxHandle = mailboxHandle,
                deliveryCapability = deliveryCapability,
                attachment = attachment,
            )
        }.recoverCatching { error ->
            if (!shouldRefreshMailboxCapability(error)) {
                throw error
            }
            val newRoute = refreshMailboxRouteForAttachment(
                threadId = threadId,
                fallbackMailboxHandle = mailboxHandle,
                fallbackDeliveryCapability = deliveryCapability,
            )
            refreshedRoute = newRoute
            relayClient().uploadAttachment(
                mailboxHandle = newRoute.first,
                deliveryCapability = newRoute.second,
                attachment = attachment,
            )
        }.getOrThrow()
        return refreshedRoute ?: (mailboxHandle to deliveryCapability)
    }

    private fun launchAttachmentChunkUploads(pendingUploads: List<PendingAttachmentChunkUpload>) {
        if (pendingUploads.isEmpty()) {
            return
        }
        viewModelScope.launch {
            pendingUploads.forEach { upload ->
                runCatching {
                    uploadAttachmentChunksWithRefresh(upload)
                }.onFailure { error ->
                    state = state.copy(
                        errorMessage = error.message ?: "Attachment upload failed.",
                        statusMessage = "Attachment upload failed. Sync and retry if the recipient cannot download it.",
                    )
                }
            }
        }
    }

    private suspend fun uploadAttachmentChunksWithRefresh(upload: PendingAttachmentChunkUpload) {
        var mailboxHandle = upload.initialMailboxHandle
        var deliveryCapability = upload.initialDeliveryCapability
        try {
            upload.chunkFiles.sortedBy { it.descriptor.index }.forEach { chunkFile ->
                val chunk = withContext(Dispatchers.IO) {
                    AttachmentCrypto.readEncryptedChunkFile(chunkFile.file)
                }
                runCatching {
                    relayClient().uploadAttachmentChunk(
                        mailboxHandle = mailboxHandle,
                        deliveryCapability = deliveryCapability,
                        attachmentId = upload.attachmentId,
                        chunk = chunk,
                    )
                }.recoverCatching { error ->
                    if (!shouldRefreshMailboxCapability(error)) {
                        throw error
                    }
                    val refreshedRoute = refreshMailboxRouteForAttachment(
                        threadId = upload.threadId,
                        fallbackMailboxHandle = mailboxHandle,
                        fallbackDeliveryCapability = deliveryCapability,
                    )
                    mailboxHandle = refreshedRoute.first
                    deliveryCapability = refreshedRoute.second
                    relayClient().uploadAttachmentChunk(
                        mailboxHandle = mailboxHandle,
                        deliveryCapability = deliveryCapability,
                        attachmentId = upload.attachmentId,
                        chunk = chunk,
                    )
                }.getOrThrow()
            }
            state = state.copy(statusMessage = "Attachment upload finished.", errorMessage = null)
        } finally {
            withContext(Dispatchers.IO) {
                upload.tempDirectory.deleteRecursively()
            }
        }
    }

    private suspend fun refreshMailboxRouteForAttachment(
        threadId: String,
        fallbackMailboxHandle: String,
        fallbackDeliveryCapability: String,
    ): Pair<String, String> {
        val identity = state.currentIdentity ?: return fallbackMailboxHandle to fallbackDeliveryCapability
        registerAndSync(identity, preferredThreadId = threadId, presentation = SyncPresentation.Silent)
        val refreshedThread = state.threads.firstOrNull { it.id == threadId }
        return (refreshedThread?.mailboxHandle ?: fallbackMailboxHandle) to
            (refreshedThread?.deliveryCapability ?: fallbackDeliveryCapability)
    }

    private fun shouldRefreshMailboxCapability(error: Throwable): Boolean {
        val message = error.message.orEmpty()
        return message.contains("capability", ignoreCase = true) ||
            message.contains("expired", ignoreCase = true) ||
            message.contains("mailbox", ignoreCase = true) ||
            message.contains("session expired", ignoreCase = true) ||
            message.contains("HTTP 401", ignoreCase = true) ||
            message.contains("HTTP 403", ignoreCase = true)
    }

    private fun endOrRejectActiveCall(kind: String, action: String, finalPhase: CallPhase) {
        val call = state.activeCall ?: return
        val identity = state.currentIdentity
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == call.threadId }
        rememberLocallyClosedCall(call.callId)
        rememberCallHistory(call, kind = kind)
        callTimeoutJob?.cancel()
        stopCallCue()
        stopLocalCallMedia()
        state = state.copy(
            activeCall = null,
            statusMessage = "Closing encrypted call signaling...",
            errorMessage = null,
        )
        NotrusNotificationCenter.cancelCallNotification(applicationContext, call.callId)
        stopCallService()
        if (identity == null || thread == null) {
            state = state.copy(activeCall = null)
            return
        }
        viewModelScope.launch {
            runCatching {
                postCallSignal(
                    thread = thread,
                    identity = identity,
                    callId = call.callId,
                    kind = kind,
                    action = action,
                )
            }.onSuccess {
                state = state.copy(
                    statusMessage = "Call signaling closed.",
                    errorMessage = null,
                )
                NotrusNotificationCenter.cancelCallNotification(applicationContext, call.callId)
                stopCallService()
            }.onFailure { error ->
                state = state.copy(errorMessage = error.message ?: "Android could not close the call cleanly.")
            }
        }
    }

    private fun scheduleCallTimeout(callId: String) {
        callTimeoutJob?.cancel()
        callTimeoutJob = viewModelScope.launch {
            delay(45_000L)
            val call = state.activeCall ?: return@launch
            if (call.callId != callId) {
                return@launch
            }
            if (call.phase == CallPhase.Calling ||
                call.phase == CallPhase.Ringing ||
                call.phase == CallPhase.Incoming ||
                call.phase == CallPhase.Connecting
            ) {
                rememberLocallyClosedCall(call.callId)
                rememberCallHistory(call, kind = "call-timeout")
                val timedOutCall = call.copy(
                    phase = CallPhase.TimedOut,
                    updatedAt = Instant.now().toString(),
                    routingStatus = "The call was not answered in time.",
                )
                state = state.copy(
                    activeCall = timedOutCall,
                    statusMessage = "Call timed out.",
                    errorMessage = null,
                )
                stopCallCue()
                stopLocalCallMedia()
                postCallNotificationIfNeeded(
                    timedOutCall,
                    missed = call.direction == CallDirection.Incoming,
                    foregroundAllowed = call.direction == CallDirection.Outgoing,
                )
                stopCallService()
                val identity = state.currentIdentity
                val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == call.threadId }
                if (identity != null && thread != null) {
                    viewModelScope.launch {
                        runCatching {
                            postCallSignal(
                                thread = thread,
                                identity = identity,
                                callId = call.callId,
                                kind = if (call.direction == CallDirection.Incoming) "call-missed" else "call-timeout",
                                action = if (call.direction == CallDirection.Incoming) "voice-missed" else "voice-timeout",
                            )
                        }
                    }
                }
            }
        }
    }

    private fun scheduleCallMediaWatchdog(callId: String) {
        callMediaWatchdogJob?.cancel()
        callMediaWatchdogJob = viewModelScope.launch {
            delay(CALL_MEDIA_CONNECT_TIMEOUT_MS)
            val call = state.activeCall ?: return@launch
            if (call.callId != callId || call.phase in terminalCallPhases() || call.phase == CallPhase.SignalingReady) {
                return@launch
            }
            rememberLocallyClosedCall(call.callId)
            val failedCall = call.copy(
                phase = CallPhase.Failed,
                updatedAt = Instant.now().toString(),
                mediaStatus = "Call media did not become active.",
                routingStatus = "RingRTC did not report media connection in time; audio was cleaned up.",
            )
            state = state.copy(
                activeCall = failedCall,
                statusMessage = "Call media failed.",
                errorMessage = "The call could not start audio. Check microphone permission, audio route, and TURN/network settings.",
            )
            stopCallCue()
            val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == call.threadId }
            if (thread != null) {
                postTerminalCallSignalIfPossible(
                    thread = thread,
                    callId = call.callId,
                    kind = "call-error",
                    action = "voice-error",
                )
            }
            postCallNotificationIfNeeded(failedCall, foregroundAllowed = true)
            stopLocalCallMedia(cancelWatchdog = false)
            stopCallService()
        }
    }

    private fun playCallCueIfEnabled(incoming: Boolean) {
        if (!state.callRingtoneEnabled) {
            return
        }
        stopCallCue()
        callCueJob = viewModelScope.launch {
            if (incoming) {
                val ringtone = runCatching {
                    val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                        ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                        ?: return@runCatching null
                    RingtoneManager.getRingtone(applicationContext, uri)
                }.getOrNull()
                if (ringtone == null) {
                    val fallback = runCatching { ToneGenerator(AudioManager.STREAM_RING, 65) }.getOrNull() ?: return@launch
                    try {
                        while (isActive) {
                            fallback.startTone(ToneGenerator.TONE_SUP_RINGTONE, 1_400)
                            delay(2_200L)
                        }
                    } finally {
                        fallback.release()
                    }
                    return@launch
                }
                try {
                    ringtone.audioAttributes = AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        ringtone.isLooping = true
                    }
                    ringtone.play()
                    while (isActive) {
                        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P && !ringtone.isPlaying) {
                            ringtone.play()
                        }
                        delay(500L)
                    }
                } finally {
                    ringtone.stop()
                }
            } else {
                val toneGenerator = runCatching {
                    ToneGenerator(AudioManager.STREAM_RING, 45)
                }.getOrNull() ?: return@launch
                try {
                    while (isActive) {
                        toneGenerator.startTone(ToneGenerator.TONE_PROP_BEEP, 700)
                        delay(3_600L)
                    }
                } finally {
                    toneGenerator.release()
                }
            }
        }
    }

    private fun stopCallCue() {
        callCueJob?.cancel()
        callCueJob = null
    }

    private fun prepareLocalCallMedia(muted: Boolean): String? {
        callAudioCompatibilityRejection()?.let { reason ->
            state.activeCall?.let { rememberLocallyClosedCall(it.callId) }
            stopLocalCallMedia()
            settings.edit()
                .putString(KEY_LAST_CALL_AUDIO_FAILURE, reason)
                .apply()
            state = state.copy(
                activeCall = state.activeCall?.copy(
                    phase = CallPhase.Failed,
                    updatedAt = Instant.now().toString(),
                    mediaStatus = "Android call audio is disabled on this device.",
                    routingStatus = "RingRTC native offer creation is blocked before startup.",
                ),
                errorMessage = reason,
            )
            return null
        }
        return runCatching {
            startCallAudioSession(speakerEnabled = state.activeCall?.speakerEnabled == true)
            mediaEngine().startLocalAudio(muted)
        }.getOrElse { error ->
            state.activeCall?.let { rememberLocallyClosedCall(it.callId) }
            stopLocalCallMedia()
            settings.edit()
                .putString(KEY_LAST_CALL_AUDIO_FAILURE, error.message ?: error.javaClass.simpleName)
                .apply()
            state = state.copy(
                activeCall = state.activeCall?.copy(
                    phase = CallPhase.Failed,
                    updatedAt = Instant.now().toString(),
                    routingStatus = "Signal RingRTC microphone setup failed.",
                ),
                errorMessage = error.message ?: "Android could not prepare the microphone for this call.",
            )
            null
        }
    }

    private fun mediaEngine(): NotrusCallMediaEngine =
        run {
            requireCallAudioSupportedForNativeMedia()
            callMediaEngine ?: NotrusCallMediaEngine(applicationContext) { event ->
                onRingRtcRuntimeEvent(event)
            }.also { callMediaEngine = it }
        }

    private fun onRingRtcRuntimeEvent(event: NotrusCallRuntimeEvent) {
        viewModelScope.launch {
            if (callMediaStopping) {
                return@launch
            }
            val call = state.activeCall ?: return@launch
            if (event.callId != null && event.callId != call.callId) {
                return@launch
            }
            if (event.callId == null && event.kind.startsWith("ringrtc-")) {
                return@launch
            }
            val now = Instant.now().toString()
            val updatedCall = when (event.kind) {
                "ringrtc-media-connected" -> {
                    val connectedAt = call.connectedAt ?: now
                    call.copy(
                        phase = CallPhase.SignalingReady,
                        connectedAt = connectedAt,
                        updatedAt = now,
                        mediaStatus = "RingRTC media connected.",
                        routingStatus = event.detail,
                    )
                }
                "ringrtc-reconnecting" -> call.copy(
                    updatedAt = now,
                    mediaStatus = "RingRTC media is reconnecting.",
                    routingStatus = event.detail,
                )
                "ringrtc-local-audio",
                "ringrtc-local-audio-pending" -> call.copy(
                    updatedAt = now,
                    mediaStatus = event.detail,
                )
                "ringrtc-remote-audio",
                "ringrtc-audio-levels",
                "ringrtc-route",
                "ringrtc-ringing",
                "ringrtc-proceed" -> call.copy(
                    updatedAt = now,
                    routingStatus = event.detail,
                )
                "ringrtc-ended" -> call.copy(
                    phase = CallPhase.Ended,
                    updatedAt = now,
                    routingStatus = event.detail,
                )
                "ringrtc-failed" -> call.copy(
                    phase = CallPhase.Failed,
                    updatedAt = now,
                    routingStatus = event.detail,
                )
                else -> call.copy(
                    updatedAt = now,
                    routingStatus = event.detail,
                )
            }
            if (updatedCall == call) {
                return@launch
            }
            state = state.copy(
                activeCall = updatedCall,
                statusMessage = when (updatedCall.phase) {
                    CallPhase.SignalingReady -> "Encrypted call media connected."
                    CallPhase.Failed -> "Call media failed."
                    CallPhase.Ended -> "Call ended."
                    else -> state.statusMessage
                },
            )
            when (updatedCall.phase) {
                CallPhase.SignalingReady -> {
                    callMediaWatchdogJob?.cancel()
                    callMediaWatchdogJob = null
                    settleCallAudioRoute(updatedCall.callId)
                    stopCallCue()
                    postCallNotificationIfNeeded(updatedCall, foregroundAllowed = true)
                    startOrUpdateCallService(updatedCall)
                }
                CallPhase.Failed,
                CallPhase.Ended -> {
                    stopCallCue()
                    rememberLocallyClosedCall(updatedCall.callId)
                    val thread = (state.threads + state.archivedThreads)
                        .firstOrNull { it.id == updatedCall.threadId }
                    if (thread != null) {
                        postTerminalCallSignalIfPossible(
                            thread = thread,
                            callId = updatedCall.callId,
                            kind = if (updatedCall.phase == CallPhase.Failed) "call-error" else "call-ended",
                            action = if (updatedCall.phase == CallPhase.Failed) "voice-error" else "voice-ended",
                        )
                    }
                    postCallNotificationIfNeeded(updatedCall, foregroundAllowed = true)
                    stopLocalCallMedia()
                    stopCallService()
                }
                else -> {
                    if (event.kind == "ringrtc-proceed" || event.kind == "ringrtc-route") {
                        settleCallAudioRoute(updatedCall.callId)
                    }
                }
            }
        }
    }

    private fun startCallAudioSession(speakerEnabled: Boolean) {
        callAudioDeviceManager.startVoiceSession(speakerEnabled = speakerEnabled) {
            val failedCall = state.activeCall
            state = state.copy(
                activeCall = failedCall?.copy(
                    phase = CallPhase.Failed,
                    updatedAt = Instant.now().toString(),
                    routingStatus = "Android audio focus was lost.",
                ),
            )
            failedCall?.let { call ->
                rememberLocallyClosedCall(call.callId)
                (state.threads + state.archivedThreads)
                    .firstOrNull { it.id == call.threadId }
                    ?.let { thread ->
                        postTerminalCallSignalIfPossible(
                            thread = thread,
                            callId = call.callId,
                            kind = "call-error",
                            action = "voice-error",
                        )
                    }
                state.activeCall?.takeIf { it.callId == call.callId }?.let {
                    postCallNotificationIfNeeded(it, foregroundAllowed = true)
                }
            }
            stopLocalCallMedia()
            stopCallService()
        }
        state.activeCall?.callId?.let(::settleCallAudioRoute)
    }

    private fun applyCallAudioRoute(speakerEnabled: Boolean) {
        callAudioDeviceManager.applyRoute(speakerEnabled)
    }

    private fun settleCallAudioRoute(callId: String) {
        callAudioRouteSettleJob?.cancel()
        callAudioRouteSettleJob = viewModelScope.launch {
            val startedAt = System.currentTimeMillis()
            while (isActive && System.currentTimeMillis() - startedAt <= CALL_AUDIO_ROUTE_SETTLE_MS) {
                val call = state.activeCall ?: return@launch
                if (call.callId != callId || call.phase in terminalCallPhases()) {
                    return@launch
                }
                runCatching { applyCallAudioRoute(call.speakerEnabled) }
                delay(CALL_AUDIO_ROUTE_SETTLE_RETRY_MS)
            }
        }
    }

    private fun stopLocalCallMedia(cancelWatchdog: Boolean = true) {
        if (cancelWatchdog) {
            callMediaWatchdogJob?.cancel()
            callMediaWatchdogJob = null
        }
        callAudioRouteSettleJob?.cancel()
        callAudioRouteSettleJob = null
        if (callMediaStopping) {
            return
        }
        callMediaStopping = true
        try {
            callMediaEngine?.release()
            callMediaEngine = null
            callAudioDeviceManager.stopVoiceSession()
        } finally {
            callMediaStopping = false
        }
    }

    private fun startOrUpdateCallService(call: ActiveCallState) {
        if (call.phase in setOf(
                CallPhase.RequestingPermission,
                CallPhase.PermissionDenied,
                CallPhase.Incoming,
                CallPhase.Ended,
                CallPhase.Failed,
                CallPhase.TimedOut,
            )
        ) {
            stopCallService()
            return
        }
        runCatching {
            NotrusCallService.start(
                context = applicationContext,
                callId = call.callId,
                threadId = call.threadId,
                identityId = state.currentIdentity?.id,
                remoteName = call.remoteName,
                status = callPhaseLabelForService(call),
                startedAt = call.startedAt,
                connectedAt = call.connectedAt,
            )
        }
    }

    private fun stopCallService() {
        runCatching {
            NotrusCallService.stop(applicationContext)
        }
    }

    private fun callPhaseLabelForService(call: ActiveCallState): String =
        when (call.phase) {
            CallPhase.RequestingPermission -> "Requesting microphone permission"
            CallPhase.PermissionDenied -> "Microphone permission required"
            CallPhase.Incoming -> "Incoming encrypted voice call"
            CallPhase.Calling -> "Calling"
            CallPhase.Ringing -> "Ringing"
            CallPhase.Connecting -> "Connecting media"
            CallPhase.SignalingReady -> "Connected"
            CallPhase.Ended -> "Call ended"
            CallPhase.Failed -> "Call failed"
            CallPhase.TimedOut -> "Call timed out"
        }

    private fun staleIncomingCallReason(
        call: ActiveCallState,
        thread: ConversationThread,
        identityId: String,
    ): String? {
        if (call.direction != CallDirection.Incoming) {
            return null
        }
        val latestSignal = thread.callSignals
            .filter { it.callId == call.callId }
            .let(::latestCallStateSignal)
        if (latestSignal != null &&
            latestSignal.senderId != identityId &&
            latestSignal.kind in terminalCallSignalKinds()
        ) {
            return "closed"
        }
        val startedAt = runCatching { Instant.parse(call.startedAt) }.getOrNull()
        if (startedAt != null && Instant.now().minusSeconds(45).isAfter(startedAt)) {
            return "expired"
        }
        return null
    }

    private fun terminalCallSignalKinds(): Set<String> =
        setOf("call-rejected", "call-busy", "call-timeout", "call-missed", "call-ended", "call-error")

    private fun terminalCallPhases(): Set<CallPhase> =
        setOf(CallPhase.PermissionDenied, CallPhase.Ended, CallPhase.Failed, CallPhase.TimedOut)

    private fun callSignalInstant(signal: RelayCallSignal): Instant =
        runCatching { Instant.parse(signal.createdAt) }.getOrDefault(Instant.EPOCH)

    private fun callSignalKindPriority(kind: String): Int =
        when (kind) {
            "call-error" -> 90
            in terminalCallSignalKinds() -> 85
            "call-answer" -> 80
            "call-ice-candidate" -> 75
            "call-opaque" -> 74
            "call-accepted" -> 70
            "call-ringing" -> 60
            "call-offer" -> 50
            else -> 0
        }

    private fun compareCallSignals(left: RelayCallSignal, right: RelayCallSignal): Int {
        val timeCompare = callSignalInstant(left).compareTo(callSignalInstant(right))
        if (timeCompare != 0) {
            return timeCompare
        }
        val priorityCompare = callSignalKindPriority(left.kind).compareTo(callSignalKindPriority(right.kind))
        if (priorityCompare != 0) {
            return priorityCompare
        }
        return left.eventId.compareTo(right.eventId)
    }

    private fun latestCallSignal(signals: Iterable<RelayCallSignal>): RelayCallSignal? =
        signals.maxWithOrNull { left, right -> compareCallSignals(left, right) }

    private fun latestCallStateSignal(signals: Iterable<RelayCallSignal>): RelayCallSignal? =
        signals
            .filter { it.kind != "call-ice-candidate" && it.kind != "call-opaque" }
            .maxWithOrNull { left, right -> compareCallSignals(left, right) }

    private fun rememberLocallyClosedCall(callId: String) {
        val normalized = callId.trim()
        if (normalized.isBlank()) {
            return
        }
        locallyClosedCallIds.add(normalized)
        if (locallyClosedCallIds.size > 80) {
            locallyClosedCallIds
                .drop((locallyClosedCallIds.size - 80).coerceAtLeast(0))
                .toSet()
                .also {
                    locallyClosedCallIds.clear()
                    locallyClosedCallIds.addAll(it)
                }
        }
        settings.edit().putStringSet(KEY_LOCALLY_CLOSED_CALL_IDS, locallyClosedCallIds.toSet()).apply()
    }

    private fun forgetLocallyClosedCall(callId: String) {
        if (locallyClosedCallIds.remove(callId.trim())) {
            settings.edit().putStringSet(KEY_LOCALLY_CLOSED_CALL_IDS, locallyClosedCallIds.toSet()).apply()
        }
    }

    private fun postCallNotificationIfNeeded(
        call: ActiveCallState,
        missed: Boolean = false,
        foregroundAllowed: Boolean = false,
    ) {
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == call.threadId }
        if (thread?.muted == true && call.direction == CallDirection.Incoming) {
            return
        }
        if (!foregroundAllowed && NotrusNotificationPrefs.isAppForeground(applicationContext)) {
            return
        }
        NotrusNotificationCenter.postCallNotification(
            context = applicationContext,
            settings = NotrusNotificationPrefs.notificationPreferences(applicationContext),
            privacyModeEnabled = state.privacyModeEnabled,
            identityId = state.currentIdentity?.id,
            call = call,
            missed = missed,
            allowFullScreenIntent = !NotrusNotificationPrefs.isAppForeground(applicationContext),
        )
    }

    private fun rememberCallHistory(
        call: ActiveCallState,
        kind: String,
        createdAt: String = Instant.now().toString(),
        senderId: String? = null,
    ) {
        val identity = state.currentIdentity ?: return
        val thread = (state.threads + state.archivedThreads).firstOrNull { it.id == call.threadId }
        val currentRecord = currentStoredRecord(identity.id) ?: return
        val existingRecord = currentRecord.threadRecords[call.threadId]
        val protocol = thread?.protocol ?: existingRecord?.protocol ?: DIRECT_PROTOCOL
        val record = existingRecord ?: ConversationThreadRecord(
            protocol = protocol,
            signalPeerUserId = call.remoteUserId.takeIf { protocol == DIRECT_PROTOCOL },
        )
        val cached = CachedCallState(
            callId = call.callId,
            createdAt = createdAt,
            kind = kind,
            remoteName = call.remoteName,
            remoteUserId = call.remoteUserId,
            senderId = senderId ?: identity.id,
            threadId = call.threadId,
        )
        val previous = record.callHistory[call.callId]
        if (previous != null && previous.createdAt > cached.createdAt) {
            return
        }
        val updatedRecord = record.copy(callHistory = record.callHistory + (call.callId to cached))
        val updatedRecords = currentRecord.threadRecords + (call.threadId to updatedRecord)
        persistStoredRecord(currentRecord.copy(threadRecords = updatedRecords))
        if (state.currentIdentity?.id == identity.id) {
            state = state.copy(threadRecords = state.threadRecords + (call.threadId to updatedRecord))
        }
    }

    private suspend fun postCallSignal(
        thread: ConversationThread,
        identity: LocalIdentity,
        callId: String,
        kind: String,
        action: String,
        mediaDescriptionOverride: NotrusCallMediaDescription? = null,
    ): String {
        var mailboxHandle = thread.mailboxHandle
            ?: error("This conversation is missing its mailbox handle.")
        var deliveryCapability = thread.deliveryCapability
            ?: error("This conversation is missing its delivery capability.")
        val iceConfig = if (kind == "call-offer" || kind == "call-answer") {
            relayClient().callIceServers(forceTurn = state.privacyModeEnabled && state.callsForceTurnInPrivacyMode)
        } else {
            null
        }
        val signal = signedCallSignal(
            threadId = thread.id,
            senderId = identity.id,
            callId = callId,
            kind = kind,
            encryptedPayload = callSignalPayload(
                identity = identity,
                action = action,
                kind = kind,
                callId = callId,
                thread = thread,
                iceConfig = iceConfig,
                mediaDescriptionOverride = mediaDescriptionOverride,
            ),
        )
        runCatching {
            check(
                relayClient().postCallSignal(
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    signal = signal,
                ),
            ) { "The relay rejected the call signal." }
        }.recoverCatching { error ->
            if (!shouldRefreshMailboxCapability(error)) {
                throw error
            }
            val refreshedRoute = refreshMailboxRouteForAttachment(
                threadId = thread.id,
                fallbackMailboxHandle = mailboxHandle,
                fallbackDeliveryCapability = deliveryCapability,
            )
            mailboxHandle = refreshedRoute.first
            deliveryCapability = refreshedRoute.second
            check(
                relayClient().postCallSignal(
                    mailboxHandle = mailboxHandle,
                    deliveryCapability = deliveryCapability,
                    signal = signal,
                ),
            ) { "The relay rejected the call signal." }
        }.onFailure {
            if (kind.isRingRtcTransportKind()) {
                callMediaEngine?.markCurrentSignalFailed()
            }
        }.getOrThrow()
        if (kind.isRingRtcTransportKind()) {
            callMediaEngine?.markCurrentSignalSent()
        }
        return callRoutingStatus(iceConfig)
    }

    private fun signedCallSignal(
        threadId: String,
        senderId: String,
        callId: String,
        kind: String,
        encryptedPayload: String,
    ): RelayCallSignal {
        val unsigned = RelayCallSignal(
            callId = callId,
            createdAt = Instant.now().toString(),
            encryptedPayload = encryptedPayload,
            eventId = UUID.randomUUID().toString().lowercase(),
            kind = kind,
            senderId = senderId,
            signature = "",
            threadId = threadId,
        )
        val signature = identityProvider.signIdentityText(senderId, callSignalSignaturePayload(unsigned))
        return unsigned.copy(signature = signature)
    }

    private fun callSignalSignaturePayload(signal: RelayCallSignal): String =
        "{" +
            "\"callId\":${JSONObject.quote(signal.callId)}," +
            "\"createdAt\":${JSONObject.quote(signal.createdAt)}," +
            "\"encryptedPayload\":${JSONObject.quote(signal.encryptedPayload)}," +
            "\"eventId\":${JSONObject.quote(signal.eventId)}," +
            "\"kind\":${JSONObject.quote(signal.kind)}," +
            "\"senderId\":${JSONObject.quote(signal.senderId)}," +
            "\"threadId\":${JSONObject.quote(signal.threadId)}" +
            "}"

    private suspend fun callSignalPayload(
        identity: LocalIdentity,
        action: String,
        kind: String,
        callId: String,
        thread: ConversationThread,
        iceConfig: RelayIceServerConfig?,
        mediaDescriptionOverride: NotrusCallMediaDescription? = null,
    ): String {
        val remote = callRemoteParticipant(thread, identity.id)
            ?: error("Voice calls are currently limited to one-to-one conversations.")
        val routingMode = iceConfig?.routingMode ?: "standard"
        val forceTurnOnly = routingMode.equals("turn-only", ignoreCase = true)
        val serverTypes = JSONArray()
        iceConfig?.iceServers
            ?.flatMap { it.urls }
            ?.map { url ->
                when {
                    url.startsWith("turn:", ignoreCase = true) || url.startsWith("turns:", ignoreCase = true) -> "turn"
                    url.startsWith("stun:", ignoreCase = true) || url.startsWith("stuns:", ignoreCase = true) -> "stun"
                    else -> "custom"
                }
            }
            ?.distinct()
            ?.forEach { serverTypes.put(it) }
        if (kind == "call-offer" || kind == "call-answer") {
            requireCallAudioSupportedForNativeMedia()
        }
        val mediaDescription = mediaDescriptionOverride?.toJsonObject(forceTurnOnly = forceTurnOnly) ?: when (kind) {
            "call-offer" -> mediaEngine()
                .createOffer(
                    callId = callId,
                    iceConfig = iceConfig,
                    localUserId = identity.id,
                    remoteUserId = remote.id,
                )
                .toJsonObject(forceTurnOnly = forceTurnOnly)
            "call-answer" -> {
                val remoteOfferSignal = thread.callSignals
                    .filter { it.callId == callId && it.kind == "call-offer" }
                    .let(::latestCallSignal)
                    ?: error("The incoming call offer is missing its RingRTC media description.")
                val remoteOffer = decodeCallMediaDescription(remoteOfferSignal)
                    ?: error("The incoming call offer is missing its RingRTC media description.")
                requireCompatibleCallMediaEngine(remoteOffer, "incoming offer")
                mediaEngine()
                    .createAnswer(
                        callId = callId,
                        iceConfig = iceConfig,
                        localUserId = identity.id,
                        remoteUserId = remoteOfferSignal.senderId,
                        remoteOffer = remoteOffer,
                    )
                    .toJsonObject(forceTurnOnly = forceTurnOnly)
            }
            else -> staticCallMediaDescriptionJson(
                kind = kind,
                routingMode = routingMode,
                forceTurnOnly = forceTurnOnly,
            )
        }
        val payload = JSONObject()
            .put("action", action)
            .put("kind", kind)
            .put("media", "voice")
            .put("mediaEngine", "signal-ringrtc-call-manager")
            .put("mediaDescription", mediaDescription)
            .put("routingMode", routingMode)
            .put("serverTypes", serverTypes)
            .put("version", 1)
        return Base64.encodeToString(payload.toString().toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
    }

    private suspend fun postPendingRingRtcIceCandidates(
        thread: ConversationThread,
        identity: LocalIdentity,
        callId: String,
    ) {
        repeat(6) { attempt ->
            delay(if (attempt == 0) 180L else 420L)
            val batches = callMediaEngine?.drainPendingIceCandidates().orEmpty()
            for (mediaDescription in batches) {
                val signalKind = if (mediaDescription.type.equals("opaque", ignoreCase = true)) {
                    "call-opaque"
                } else {
                    "call-ice-candidate"
                }
                postCallSignal(
                    thread = thread,
                    identity = identity,
                    callId = callId,
                    kind = signalKind,
                    action = if (signalKind == "call-opaque") "voice-opaque" else "voice-ice-candidate",
                    mediaDescriptionOverride = mediaDescription,
                )
            }
        }
    }

    private fun NotrusCallMediaDescription.toJsonObject(forceTurnOnly: Boolean): JSONObject {
        val candidates = JSONArray()
        iceCandidates.forEach { candidate ->
            candidates.put(
                JSONObject()
                    .put("sdpMid", candidate.sdpMid)
                    .put("sdpMLineIndex", candidate.sdpMLineIndex)
                    .put("sdp", candidate.sdp),
            )
        }
        val ringRtcCandidates = JSONArray()
        ringRtcIceCandidates.forEach { candidate -> ringRtcCandidates.put(candidate) }
        return JSONObject()
            .put("type", type)
            .put("sdp", sdp)
            .put("iceCandidates", candidates)
            .put("iceCandidatePolicy", if (forceTurnOnly) "relay-only" else iceCandidatePolicy)
            .put("dtlsSrtp", true)
            .put("identityBinding", "notrus-signed-call-signal-v1")
            .put("mediaEngine", "signal-ringrtc-call-manager")
            .apply {
                ringRtcCallId?.let { put("ringRtcCallId", java.lang.Long.toUnsignedString(it)) }
                ringRtcPayload?.let { put("ringRtcPayload", it) }
                put("ringRtcIceCandidates", ringRtcCandidates)
                put("ringRtcRemoteDeviceId", ringRtcRemoteDeviceId)
            }
    }

    private fun decodeCallMediaDescription(signal: RelayCallSignal): NotrusCallMediaDescription? {
        val payloadJson = runCatching {
            JSONObject(String(Base64.decode(signal.encryptedPayload, Base64.NO_WRAP), StandardCharsets.UTF_8))
        }.getOrNull() ?: return null
        val media = payloadJson.optJSONObject("mediaDescription") ?: return null
        val candidatesJson = media.optJSONArray("iceCandidates") ?: JSONArray()
        val candidates = mutableListOf<NotrusCallIceCandidate>()
        for (index in 0 until candidatesJson.length()) {
            val item = candidatesJson.optJSONObject(index) ?: continue
            val sdp = item.optString("sdp").trim()
            if (sdp.isBlank()) {
                continue
            }
            candidates += NotrusCallIceCandidate(
                sdpMid = item.optString("sdpMid").takeIf { it.isNotBlank() },
                sdpMLineIndex = item.optInt("sdpMLineIndex", 0),
                sdp = sdp,
            )
        }
        val sdp = media.optString("sdp").trim()
        if (sdp.isBlank()) {
            return null
        }
        val ringRtcIceCandidatesJson = media.optJSONArray("ringRtcIceCandidates") ?: JSONArray()
        val ringRtcIceCandidates = mutableListOf<String>()
        for (index in 0 until ringRtcIceCandidatesJson.length()) {
            val candidate = ringRtcIceCandidatesJson.optString(index).trim()
            if (candidate.isNotBlank()) {
                ringRtcIceCandidates += candidate
            }
        }
        return NotrusCallMediaDescription(
            type = media.optString("type").ifBlank { "offer" },
            sdp = sdp,
            iceCandidates = candidates,
            iceCandidatePolicy = media.optString("iceCandidatePolicy").ifBlank { "all-candidates" },
            ringRtcCallId = decodeRingRtcCallId(media),
            ringRtcPayload = media.optString("ringRtcPayload").takeIf { it.isNotBlank() },
            ringRtcIceCandidates = ringRtcIceCandidates,
            ringRtcRemoteDeviceId = media.optInt("ringRtcRemoteDeviceId", 1),
        )
    }

    private fun decodeRingRtcCallId(media: JSONObject): Long? {
        if (!media.has("ringRtcCallId")) {
            return null
        }
        val raw = media.optString("ringRtcCallId").trim()
        if (raw.isBlank()) {
            return null
        }
        return runCatching { java.lang.Long.parseUnsignedLong(raw) }
            .getOrElse { media.optLong("ringRtcCallId") }
    }

    private fun requireCompatibleCallMediaEngine(description: NotrusCallMediaDescription, role: String) {
        if (description.ringRtcPayload != null && description.ringRtcCallId != null) {
            return
        }
        if (description.sdp.contains("a=notrus-media-engine:native-webrtc-audio", ignoreCase = true) ||
            description.sdp.lineSequence().any { it.startsWith("a=fingerprint:", ignoreCase = true) }
        ) {
            error("The $role uses the legacy native WebRTC media engine. This Android build uses Signal RingRTC and cannot answer that client until the peer is updated.")
        }
        if (!description.sdp.lineSequence().any { it.startsWith("a=fingerprint:", ignoreCase = true) }) {
            error("The $role WebRTC SDP is missing its DTLS fingerprint.")
        }
    }

    private fun staticCallMediaDescriptionJson(
        kind: String,
        routingMode: String,
        forceTurnOnly: Boolean,
    ): JSONObject =
        JSONObject()
            .put("type", if (kind == "call-accepted" || kind == "call-answer") "answer" else "offer")
            .put("sdp", callMediaDescriptionSdp(kind = kind, routingMode = routingMode, forceTurnOnly = forceTurnOnly))
            .put("iceCandidates", JSONArray())
            .put("iceCandidatePolicy", if (forceTurnOnly) "relay-only" else "all-candidates")
            .put("dtlsSrtp", true)
            .put("identityBinding", "notrus-signed-call-signal-v1")

    private fun callMediaDescriptionSdp(kind: String, routingMode: String, forceTurnOnly: Boolean): String {
        val sdpRole = if (kind == "call-accepted" || kind == "call-answer") "answer" else "offer"
        val icePolicy = if (forceTurnOnly) "turn-only" else routingMode
        return listOf(
            "v=0",
            "o=notrus 0 0 IN IP4 0.0.0.0",
            "s=Notrus encrypted voice $sdpRole",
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
            "a=notrus-routing:$icePolicy",
            "a=notrus-identity-binding:notrus-signed-call-signal-v1",
            "a=rtpmap:111 opus/48000/2",
        ).joinToString("\r\n") + "\r\n"
    }

    private fun callRoutingStatus(iceConfig: RelayIceServerConfig?): String {
        if (iceConfig == null) {
            return "Call state synchronized."
        }
        val stun = if (iceConfig.stunConfigured == true) "STUN" else "no STUN"
        val turn = if (iceConfig.turnConfigured == true) "TURN" else "no TURN"
        return "Routing: ${iceConfig.routingMode ?: "standard"} ($stun / $turn)."
    }

    private fun applyRingRtcRemoteSignal(signal: RelayCallSignal, identityId: String) {
        val mediaDescription = decodeCallMediaDescription(signal) ?: return
        val engine = callMediaEngine ?: return
        if (mediaDescription.ringRtcCallId == null &&
            mediaDescription.ringRtcPayload == null &&
            mediaDescription.ringRtcIceCandidates.isEmpty()
        ) {
            state = state.copy(
                activeCall = state.activeCall?.takeIf { it.callId == signal.callId }?.copy(
                    phase = CallPhase.Failed,
                    updatedAt = Instant.now().toString(),
                    routingStatus = "The other client is using an incompatible call media engine.",
                ),
                errorMessage = "This call cannot connect because the other client does not support the Signal RingRTC call engine.",
            )
            return
        }
        if (!processedRingRtcSignalIds.add(signal.eventId)) {
            return
        }
        viewModelScope.launch {
            runCatching {
                engine.applyRemoteDescription(
                    description = mediaDescription,
                    localUserId = identityId,
                    remoteUserId = signal.senderId,
                )
                val identity = state.currentIdentity ?: return@runCatching
                val thread = (state.threads + state.archivedThreads)
                    .firstOrNull { it.id == signal.threadId }
                    ?: return@runCatching
                postPendingRingRtcIceCandidates(
                    thread = thread,
                    identity = identity,
                    callId = signal.callId,
                )
            }.onFailure {
                processedRingRtcSignalIds.remove(signal.eventId)
            }
        }
    }

    private fun reconcileCallSignals(threads: List<ConversationThread>, identityId: String) {
        val terminalKinds = terminalCallSignalKinds()
        val currentCall = state.activeCall
        if (currentCall != null) {
            threads
                .asSequence()
                .flatMap { it.callSignals.asSequence() }
                .filter {
                    it.callId == currentCall.callId &&
                        it.senderId != identityId &&
                        it.kind in setOf("call-answer", "call-ice-candidate", "call-opaque")
                }
                .sortedWith { left, right -> compareCallSignals(left, right) }
                .forEach { applyRingRtcRemoteSignal(it, identityId) }
            val latestRemoteSignal = threads
                .asSequence()
                .flatMap { it.callSignals.asSequence() }
                .filter { it.callId == currentCall.callId && it.senderId != identityId }
                .toList()
                .let(::latestCallStateSignal)
            val updatedCall = when (latestRemoteSignal?.kind) {
                "call-answer" -> {
                    val connectedAt = latestRemoteSignal.createdAt.ifBlank { Instant.now().toString() }
                    currentCall.copy(
                        phase = if (currentCall.phase == CallPhase.SignalingReady) CallPhase.SignalingReady else CallPhase.Connecting,
                        updatedAt = connectedAt,
                        connectedAt = currentCall.connectedAt ?: connectedAt,
                        mediaStatus = "RingRTC audio answer applied; waiting for media.",
                        routingStatus = "Peer accepted encrypted call signaling; connecting media.",
                    )
                }
                "call-ice-candidate" -> currentCall.copy(
                    phase = if (currentCall.phase == CallPhase.Calling) CallPhase.Ringing else currentCall.phase,
                    updatedAt = latestRemoteSignal.createdAt,
                    mediaStatus = "RingRTC media candidates updated.",
                    routingStatus = "Peer media route updated.",
                )
                "call-accepted" -> {
                    val connectedAt = latestRemoteSignal.createdAt.ifBlank { Instant.now().toString() }
                    currentCall.copy(
                        phase = if (currentCall.phase == CallPhase.SignalingReady) CallPhase.SignalingReady else CallPhase.Connecting,
                        updatedAt = connectedAt,
                        connectedAt = currentCall.connectedAt ?: connectedAt,
                        routingStatus = "Peer accepted encrypted call signaling; waiting for media answer.",
                    )
                }
                "call-ringing" -> currentCall.copy(
                    phase = CallPhase.Ringing,
                    updatedAt = latestRemoteSignal.createdAt,
                    routingStatus = "Peer is ringing.",
                )
                "call-rejected", "call-busy", "call-timeout", "call-missed", "call-ended" -> currentCall.copy(
                    phase = CallPhase.Ended,
                    updatedAt = latestRemoteSignal.createdAt,
                    routingStatus = "Peer closed the call.",
                )
                "call-error" -> currentCall.copy(
                    phase = CallPhase.Failed,
                    updatedAt = latestRemoteSignal.createdAt,
                    routingStatus = "Peer reported a call signaling error.",
                )
                else -> currentCall
            }
            if (updatedCall != currentCall) {
                if (updatedCall.phase == CallPhase.SignalingReady ||
                    updatedCall.phase == CallPhase.Connecting ||
                    updatedCall.phase == CallPhase.Ended ||
                    updatedCall.phase == CallPhase.Failed
                ) {
                    stopCallCue()
                }
                if (latestRemoteSignal?.kind in terminalKinds || updatedCall.phase == CallPhase.Ended || updatedCall.phase == CallPhase.Failed) {
                    rememberLocallyClosedCall(updatedCall.callId)
                }
                latestRemoteSignal?.let { signal ->
                    rememberCallHistory(
                        call = updatedCall,
                        kind = signal.kind,
                        createdAt = signal.createdAt,
                        senderId = signal.senderId,
                    )
                }
                if (updatedCall.phase == CallPhase.Ended || updatedCall.phase == CallPhase.Failed) {
                    stopLocalCallMedia()
                    NotrusNotificationCenter.cancelCallNotification(applicationContext, updatedCall.callId)
                    stopCallService()
                    state = state.copy(
                        activeCall = null,
                        statusMessage = if (updatedCall.phase == CallPhase.Failed) "Call failed." else "Call ended.",
                    )
                } else {
                    state = state.copy(activeCall = updatedCall)
                    postCallNotificationIfNeeded(updatedCall, foregroundAllowed = true)
                    startOrUpdateCallService(updatedCall)
                }
            }
            if (resolveCompetingIncomingOffer(currentCall, threads, identityId)) {
                return
            }
            return
        }

        if (!state.callsEnabled) {
            return
        }

        val latestIncoming = threads
            .asSequence()
            .flatMap { thread -> thread.callSignals.asSequence().map { signal -> thread to signal } }
            .groupBy { (_, signal) -> signal.callId }
            .values
            .mapNotNull { signalsForCall ->
                val latestSignal = latestCallStateSignal(signalsForCall.map { (_, signal) -> signal }) ?: return@mapNotNull null
                signalsForCall.firstOrNull { (_, signal) -> signal.eventId == latestSignal.eventId }
            }
            .filter { (_, signal) ->
                signal.senderId != identityId &&
                    signal.callId !in locallyClosedCallIds &&
                    signal.kind == "call-offer"
            }
            .filterNot { (_, signal) ->
                runCatching { Instant.parse(signal.createdAt) }
                    .getOrNull()
                    ?.let { Instant.now().minusSeconds(45).isAfter(it) }
                    ?: false
            }
            .maxWithOrNull { left, right -> compareCallSignals(left.second, right.second) }
            ?: return

        val (thread, signal) = latestIncoming
        val remote = thread.participants.firstOrNull { it.id == signal.senderId } ?: return
        if (callPreflightRejection(thread, identityId, remote) != null) {
            return
        }
        state = state.copy(
            activeCall = ActiveCallState(
                callId = signal.callId,
                threadId = thread.id,
                remoteUserId = remote.id,
                remoteName = remote.displayName.ifBlank { remote.username },
                direction = CallDirection.Incoming,
                phase = CallPhase.Incoming,
                startedAt = signal.createdAt,
                updatedAt = signal.createdAt,
                mediaStatus = CALL_SIGNALING_ONLY_MEDIA_STATUS,
                routingStatus = "Incoming encrypted call offer.",
            ),
            statusMessage = "Incoming encrypted voice call from ${remote.displayName.ifBlank { remote.username }}.",
            errorMessage = null,
        )
        scheduleCallTimeout(signal.callId)
        state.activeCall?.let {
            rememberCallHistory(
                call = it,
                kind = signal.kind,
                createdAt = signal.createdAt,
                senderId = signal.senderId,
            )
        }
        if (!thread.muted) {
            playCallCueIfEnabled(incoming = true)
        }
        state.activeCall?.let {
            postCallNotificationIfNeeded(it)
        }
    }

    private fun resolveCompetingIncomingOffer(
        currentCall: ActiveCallState,
        threads: List<ConversationThread>,
        identityId: String,
    ): Boolean {
        if (currentCall.phase in terminalCallPhases()) {
            return false
        }
        val latestCompetingOffer = threads
            .asSequence()
            .filter { it.id == currentCall.threadId }
            .flatMap { thread -> thread.callSignals.asSequence().map { signal -> thread to signal } }
            .filter { (_, signal) ->
                signal.senderId != identityId &&
                    signal.callId != currentCall.callId &&
                    signal.callId !in locallyClosedCallIds
            }
            .groupBy { (_, signal) -> signal.callId }
            .values
            .mapNotNull { signalsForCall ->
                val latestSignal = latestCallStateSignal(signalsForCall.map { (_, signal) -> signal }) ?: return@mapNotNull null
                signalsForCall.firstOrNull { (_, signal) -> signal.eventId == latestSignal.eventId }
            }
            .filter { (_, signal) -> signal.kind == "call-offer" }
            .filterNot { (_, signal) -> Instant.now().minusSeconds(45).isAfter(callSignalInstant(signal)) }
            .maxWithOrNull { left, right -> compareCallSignals(left.second, right.second) }
            ?: return false

        val (thread, signal) = latestCompetingOffer
        if (currentCall.direction != CallDirection.Outgoing ||
            currentCall.phase !in setOf(CallPhase.Calling, CallPhase.Ringing)
        ) {
            rememberLocallyClosedCall(signal.callId)
            postTerminalCallSignalIfPossible(
                thread = thread,
                callId = signal.callId,
                kind = "call-busy",
                action = "voice-busy",
            )
            return false
        }
        if (currentCall.callId <= signal.callId) {
            rememberLocallyClosedCall(signal.callId)
            postTerminalCallSignalIfPossible(
                thread = thread,
                callId = signal.callId,
                kind = "call-busy",
                action = "voice-busy",
            )
            return false
        }

        val remote = thread.participants.firstOrNull { it.id == signal.senderId } ?: return false
        rememberLocallyClosedCall(currentCall.callId)
        postTerminalCallSignalIfPossible(
            thread = thread,
            callId = currentCall.callId,
            kind = "call-ended",
            action = "voice-ended",
        )
        callTimeoutJob?.cancel()
        stopCallCue()
        stopLocalCallMedia()
        state = state.copy(
            activeCall = ActiveCallState(
                callId = signal.callId,
                threadId = thread.id,
                remoteUserId = remote.id,
                remoteName = remote.displayName.ifBlank { remote.username },
                direction = CallDirection.Incoming,
                phase = CallPhase.Incoming,
                startedAt = signal.createdAt,
                updatedAt = signal.createdAt,
                mediaStatus = CALL_SIGNALING_ONLY_MEDIA_STATUS,
                routingStatus = "Incoming encrypted call offer. Simultaneous outgoing call was closed.",
            ),
            statusMessage = "Incoming encrypted voice call from ${remote.displayName.ifBlank { remote.username }}.",
            errorMessage = null,
        )
        scheduleCallTimeout(signal.callId)
        state.activeCall?.let {
            rememberCallHistory(
                call = it,
                kind = signal.kind,
                createdAt = signal.createdAt,
                senderId = signal.senderId,
            )
        }
        if (!thread.muted) {
            playCallCueIfEnabled(incoming = true)
        }
        state.activeCall?.let { postCallNotificationIfNeeded(it) }
        return true
    }

    private fun postTerminalCallSignalIfPossible(
        thread: ConversationThread,
        callId: String,
        kind: String,
        action: String,
    ) {
        val identity = state.currentIdentity ?: return
        viewModelScope.launch {
            runCatching {
                postCallSignal(
                    thread = thread,
                    identity = identity,
                    callId = callId,
                    kind = kind,
                    action = action,
                )
            }
        }
    }

    fun revokeLinkedDevice(activity: FragmentActivity, deviceId: String) {
        val identity = state.currentIdentity ?: return
        val currentDevice = state.currentDevice ?: return

        viewModelScope.launch {
            if (!authorizeSensitiveOperation(activity, "Authorize revoking a linked Android or macOS device from this account.", maxAgeMs = 0L)) {
                return@launch
            }
            state = state.copy(isBusy = true, errorMessage = null)
            runCatching {
                val createdAt = Instant.now().toString()
                val payload = deviceActionPayload(
                    action = "device-revoke",
                    createdAt = createdAt,
                    signerDeviceId = currentDevice.id,
                    targetDeviceId = deviceId,
                    userId = identity.id,
                )
                val signature = deviceIdentityProvider.signAction(appInstanceId, payload, applicationContext.packageManager)
                val response = relayClient().revokeDevice(
                    userId = identity.id,
                    signerDeviceId = currentDevice.id,
                    targetDeviceId = deviceId,
                    createdAt = createdAt,
                    signature = signature,
                )
                state = state.copy(
                    isBusy = false,
                    linkedDeviceEvents = response.deviceEvents,
                    linkedDevices = response.devices,
                    statusMessage = "Revoked linked device ${response.revokedDeviceId}.",
                )
            }.onFailure { error ->
                state = state.copy(isBusy = false, errorMessage = error.message)
            }
        }
    }

    private fun bootstrap() {
        state = state.copy(vaultLocked = vaultStore.hasCatalog())
        refreshDeviceInventory()
        if (!state.vaultLocked) {
            state = state.copy(statusMessage = "Create the first Android profile to join your relay.")
        }
    }

    private suspend fun registerAndSync(
        identity: LocalIdentity,
        preferredThreadId: String? = state.selectedThreadId,
        presentation: SyncPresentation = SyncPresentation.Interactive,
    ) {
        val interactiveSync = presentation == SyncPresentation.Interactive
        val previousStatusMessage = state.statusMessage
        if (interactiveSync) {
            state = state.copy(
                isBusy = true,
                showSyncProgress = true,
                errorMessage = null,
                statusMessage = "Registering profile and syncing relay state...",
            )
        } else {
            state = state.copy(errorMessage = null)
        }
        var latestKnownIdentity = identity
        runCatching {
            var workingIdentity = identity
            val currentDevice = deviceIdentityProvider.descriptor(applicationContext, appInstanceId)
            state = state.copy(currentDevice = currentDevice)
            val existingRecord = currentStoredRecord(identity.id)
            if (workingIdentity.standardsSignalState != null) {
                val refreshed = StandardsSignalClient.refreshBundle(workingIdentity.standardsSignalState)
                workingIdentity = workingIdentity.copy(
                    standardsSignalReady = true,
                    standardsSignalBundle = refreshed.bundle,
                    standardsSignalState = refreshed.state,
                )
            }

            if (existingRecord != null && workingIdentity != existingRecord.identity) {
                persistStoredRecord(existingRecord.copy(identity = workingIdentity))
            }

            val (bootstrapRelay, relayHealth) = if (state.relayHealth == null) {
                relayClientAndHealth()
            } else {
                relayClient() to requireNotNull(state.relayHealth)
            }
            val registered = if (sessionIsUsable()) {
                null
            } else {
                bootstrapRelay.register(workingIdentity).also { updateRelaySession(it.session, identityId = workingIdentity.id) }
            }
            workingIdentity = registered?.let { mergeRegisteredIdentity(workingIdentity, it.user) } ?: workingIdentity
            latestKnownIdentity = workingIdentity
            existingRecord?.let { persistStoredRecord(it.copy(identity = workingIdentity)) }
            state = state.copy(
                currentIdentity = workingIdentity,
                currentDirectoryCode = workingIdentity.directoryCode,
            )
            val routineRelay = relayClient()
            applyPrivacyDelayIfEnabled(PrivacyDelayKind.Sync)
            val sync = routineRelay.sync()
            val refreshSecurityInline = interactiveSync || state.transparency == TransparencyVerificationResult.empty
            val transparencySnapshot = if (refreshSecurityInline) routineRelay.transparency() else null
            val securitySnapshot = if (refreshSecurityInline) routineRelay.securityDevices() else null
            runCatching {
                val registrationId = NotrusNotificationPrefs.wakeupRegistrationId(applicationContext, currentDevice.id)
                if (state.notificationsEnabled) {
                    routineRelay.registerNotificationWakeup(
                        mode = "workmanager-poll-v1",
                        platform = "android",
                        registrationId = registrationId,
                    )
                } else {
                    routineRelay.unregisterNotificationWakeup(registrationId = registrationId)
                }
            }
            val remoteUsers = sync.users.filter { it.id != workingIdentity.id }
            val currentDirectoryCode = sync.users.firstOrNull { it.id == workingIdentity.id }?.directoryCode ?: registered?.user?.directoryCode
            if (currentDirectoryCode != null && currentDirectoryCode != workingIdentity.directoryCode) {
                workingIdentity = workingIdentity.copy(directoryCode = currentDirectoryCode)
                latestKnownIdentity = workingIdentity
            }
            val storedRecord = currentStoredRecord(workingIdentity.id)
                ?: error("The Android profile record is missing from the local vault.")
            val mergedUsers = mergeUsers(remoteUsers, storedRecord.savedContacts)
            val contactTrustRecords = reconcileContactTrust(workingIdentity.id, mergedUsers)
            val transparency = if (transparencySnapshot != null) {
                TransparencyVerifier.verify(
                    relayOrigin = RelayClient.validateOrigin(state.relayOriginInput),
                    entryCount = transparencySnapshot.entryCount ?: transparencySnapshot.transparencyEntries.size,
                    entries = transparencySnapshot.transparencyEntries,
                    expectedHead = transparencySnapshot.transparencyHead,
                    expectedSignature = transparencySnapshot.transparencySignature,
                    signer = transparencySnapshot.transparencySigner,
                    pinnedHeads = loadTransparencyPins(),
                    pinnedSignerKeys = loadTransparencySignerPins(),
                    witnessOrigins = witnessOrigins(),
                    fetchWitness = { witnessOrigin, relayOrigin ->
                        routineRelay.fetchWitnessHead(witnessOrigin, relayOrigin)
                    },
                ).also(::persistTransparencyPinIfNeeded)
            } else {
                state.transparency
            }
            val usersById = (sync.users + storedRecord.savedContacts).associateBy { it.id }
            val materialized = withContext(Dispatchers.Default) {
                materializeThreads(
                    identity = workingIdentity,
                    relayThreads = sync.threads,
                    usersById = usersById,
                    threadRecords = storedRecord.threadRecords,
                )
            }
            val updatedRecord = storedRecord.copy(
                identity = materialized.identity,
                savedContacts = mergedUsers,
                threadRecords = materialized.threadRecords,
            )
            persistStoredRecord(updatedRecord)
            if (state.notificationsEnabled) {
                val seenIds = NotrusNotificationPrefs.loadSeenMessageIds(applicationContext, workingIdentity.id)
                sync.threads.asSequence()
                    .flatMap { it.messages.asSequence() }
                    .filter { it.senderId != workingIdentity.id }
                    .mapNotNull { message -> message.id.trim().takeIf(String::isNotBlank) }
                    .forEach { seenIds.add(it) }
                NotrusNotificationPrefs.saveSeenMessageIds(applicationContext, workingIdentity.id, seenIds)
                NotrusNotificationPrefs.markIdentityNotificationPrimed(applicationContext, workingIdentity.id)
            }
            val profiles = vaultStore.loadCatalog().identities.map { it.identity }
            val selectedThreadId = pendingNotificationThreadId
                ?.takeIf { pending -> materialized.threads.any { it.id == pending } }
                ?: preferredThreadId
                ?.takeIf { preferred -> materialized.threads.any { it.id == preferred } }
                ?: state.selectedThreadId?.takeIf { current -> materialized.threads.any { it.id == current } }
            pendingNotificationThreadId = null

            state = state.copy(
                currentIdentity = materialized.identity,
                currentDirectoryCode = currentDirectoryCode,
                currentDevice = currentDevice,
                profiles = profiles,
                contacts = mergedUsers,
                contactTrustRecords = contactTrustRecords,
                transparency = transparency,
                transparencyResetAvailable = canResetTransparencyTrust(transparency),
                linkedDeviceEvents = securitySnapshot?.deviceEvents ?: state.linkedDeviceEvents,
                linkedDevices = securitySnapshot?.devices ?: state.linkedDevices,
                threads = materialized.threads,
                archivedThreads = materialized.archivedThreads,
                relayHealth = relayHealth,
                selectedThreadId = selectedThreadId,
                pendingAttachments = if (selectedThreadId == state.selectedThreadId) state.pendingAttachments else emptyList(),
                statusMessage = if (interactiveSync) {
                    if (!transparency.chainValid) {
                        "Android sync completed, but transparency verification needs attention before you trust new keys or create new chats."
                    } else if (sync.directoryDiscoveryMode == "exact-username-or-invite" || sync.directoryDiscoveryMode == "username-or-invite") {
                        "Android sync complete. Search contacts by username or invite code, save them locally, then open secure chats and compatible group threads from this device."
                    } else {
                        "Android sync complete. Contacts, secure direct chats, and compatible group threads are ready on this device."
                    }
                } else {
                    previousStatusMessage
                },
                errorMessage = null,
                isBusy = if (interactiveSync) false else state.isBusy,
                showSyncProgress = false,
            )
            reconcileCallSignals(materialized.threads + materialized.archivedThreads, materialized.identity.id)
            drainPendingCallNotificationAction()
            if (!refreshSecurityInline) {
                scheduleBackgroundSecurityRefresh()
            }
            refreshDeviceInventory(currentDevice = currentDevice)
            startLiveEventsIfPossible()
            selectedThreadId?.let(::sendReadReceiptForThreadId)
            if (!appInForeground && state.notificationsEnabled) {
                NotrusBackgroundSyncWorker.enqueueImmediate(applicationContext)
            }
        }.onFailure { error ->
            state = if (interactiveSync) {
                state.copy(
                    isBusy = false,
                    currentIdentity = latestKnownIdentity,
                    currentDirectoryCode = latestKnownIdentity.directoryCode,
                    errorMessage = error.message ?: "Relay sync failed.",
                    showSyncProgress = false,
                )
            } else {
                state.copy(
                    currentIdentity = latestKnownIdentity,
                    currentDirectoryCode = latestKnownIdentity.directoryCode,
                    showSyncProgress = false,
                )
            }
            if (interactiveSync) {
                stopLiveEvents()
            }
            refreshDeviceInventory(currentDevice = state.currentDevice)
        }
    }

    private fun materializeThreads(
        identity: LocalIdentity,
        relayThreads: List<RelayThread>,
        usersById: Map<String, RelayUser>,
        threadRecords: Map<String, ConversationThreadRecord>,
    ): MaterializedSyncState {
        var updatedIdentity = identity
        val updatedRecords = threadRecords.toMutableMap()
        val conversations = relayThreads.sortedByDescending { relayThreadLastActivity(it) }.mapNotNull { thread ->
            val participants = thread.participantIds.map { userId ->
                usersById[userId] ?: placeholderUser(userId)
            }
            val existingRecord = updatedRecords[thread.id]

            when {
                thread.protocol == DIRECT_PROTOCOL && participants.size == 2 -> {
                    val materialized = materializeDirectSignalThread(
                        thread = thread,
                        participants = participants,
                        identity = updatedIdentity,
                        existingRecord = existingRecord,
                    )
                    updatedIdentity = materialized.identity
                    updatedRecords[thread.id] = mergeCallHistory(
                        record = materialized.record,
                        thread = thread,
                        participants = participants,
                        identityId = updatedIdentity.id,
                    )
                    materialized.thread
                }

                thread.protocol == GROUP_PROTOCOL && participants.size >= 3 -> {
                    val materialized = materializeStandardsGroupThread(
                        thread = thread,
                        participants = participants,
                        identity = updatedIdentity,
                        existingRecord = existingRecord,
                    )
                    updatedIdentity = materialized.identity
                    updatedRecords[thread.id] = mergeCallHistory(
                        record = materialized.record,
                        thread = thread,
                        participants = participants,
                        identityId = updatedIdentity.id,
                    )
                    materialized.thread
                }

                else -> {
                    val unsupported = materializeUnsupportedThread(
                        thread = thread,
                        participants = participants,
                        existingRecord = existingRecord,
                        identityId = updatedIdentity.id,
                    )
                    updatedRecords[thread.id] = mergeCallHistory(
                        record = existingRecord ?: ConversationThreadRecord(protocol = thread.protocol),
                        thread = thread,
                        participants = participants,
                        identityId = updatedIdentity.id,
                    )
                    unsupported
                }
            }
        }
        val conversationsWithLocalState = conversations.map { conversation ->
            val record = updatedRecords[conversation.id]
            conversation.copy(
                archived = MessageCachePolicy.isArchived(record),
                muted = record?.mutedAt != null,
            )
        }.filter { conversation ->
            MessageCachePolicy.shouldListAfterLocalHistoryDelete(
                record = updatedRecords[conversation.id],
                visibleMessageCount = conversation.messages.size,
                isSelected = state.selectedThreadId == conversation.id,
            )
        }
        val visibleConversations = conversationsWithLocalState.filter { !it.archived }
        val archivedConversations = conversationsWithLocalState.filter { it.archived }
        return MaterializedSyncState(
            identity = updatedIdentity,
            threadRecords = updatedRecords,
            threads = visibleConversations,
            archivedThreads = archivedConversations,
        )
    }

    private fun mergeCallHistory(
        record: ConversationThreadRecord,
        thread: RelayThread,
        participants: List<RelayUser>,
        identityId: String,
    ): ConversationThreadRecord {
        if (thread.callSignals.isEmpty()) {
            return record
        }
        val merged = record.callHistory.toMutableMap()
        thread.callSignals.forEach { signal ->
            val incoming = signal.senderId != identityId
            val remote = participants.firstOrNull { participant ->
                if (incoming) participant.id == signal.senderId else participant.id != identityId
            }
            val cached = CachedCallState(
                callId = signal.callId,
                createdAt = signal.createdAt,
                kind = signal.kind,
                remoteName = remote?.let { it.displayName.ifBlank { it.username } },
                remoteUserId = remote?.id,
                senderId = signal.senderId,
                threadId = thread.id,
            )
            val existing = merged[signal.callId]
            if (existing == null || existing.createdAt <= cached.createdAt) {
                merged[signal.callId] = cached
            }
        }
        val sortedHistory = merged.entries
            .sortedWith(compareByDescending<Map.Entry<String, CachedCallState>> { it.value.createdAt }.thenBy { it.key })
            .associate { it.key to it.value }
        return record.copy(callHistory = sortedHistory)
    }

    private fun hiddenMaterializedThread(
        thread: RelayThread,
        participants: List<RelayUser>,
        identityId: String,
        record: ConversationThreadRecord,
    ): ConversationThread =
        ConversationThread(
            deliveryCapability = thread.deliveryCapability,
            id = thread.id,
            title = resolveThreadTitle(thread, participants, identityId, record.localTitle),
            mailboxHandle = thread.mailboxHandle,
            protocol = thread.protocol,
            protocolLabel = ProtocolCatalog.label(thread.protocol),
            participants = participants,
            participantIds = thread.participantIds,
            messages = emptyList(),
            messageCount = thread.messages.size,
            attachmentCount = thread.attachmentCount,
            callSignals = thread.callSignals,
            lastActivityAt = relayThreadLastActivity(thread),
            supported = false,
            warning = "This local conversation was deleted on this Android device.",
        )

    private fun materializeDirectSignalThread(
        thread: RelayThread,
        participants: List<RelayUser>,
        identity: LocalIdentity,
        existingRecord: ConversationThreadRecord?,
    ): MaterializedThread {
        val remoteUser = participants.firstOrNull { it.id != identity.id }
        if (remoteUser == null) {
            return MaterializedThread(
                identity = identity,
                record = existingRecord ?: ConversationThreadRecord(protocol = DIRECT_PROTOCOL),
                thread = materializeUnsupportedThread(
                    thread = thread,
                    participants = participants,
                    existingRecord = existingRecord,
                    identityId = identity.id,
                    warning = "This direct thread is missing its remote participant.",
                ),
            )
        }

        var signalState = identity.standardsSignalState
            ?: return MaterializedThread(
                identity = identity,
                record = existingRecord ?: ConversationThreadRecord(protocol = DIRECT_PROTOCOL),
                thread = materializeUnsupportedThread(
                    thread = thread,
                    participants = participants,
                    existingRecord = existingRecord,
                    identityId = identity.id,
                    warning = "This Android profile is missing its local secure-message state.",
                ),
            )
        var record = existingRecord ?: ConversationThreadRecord(
            protocol = DIRECT_PROTOCOL,
            signalPeerUserId = remoteUser.id,
        )

        if (
            record.processedMessageCount > thread.messages.size ||
            thread.messages.take(record.processedMessageCount).any {
                MessageCachePolicy.shouldRequireCacheForProcessedMessage(record, it, record.messageCache[it.id])
            } ||
            (
                record.processedMessageCount > 0 &&
                    thread.messages.getOrNull(record.processedMessageCount - 1)?.id != record.lastProcessedMessageId
                )
        ) {
            record = ConversationThreadRecord(
                hiddenAt = record.hiddenAt,
                localTitle = record.localTitle,
                mutedAt = record.mutedAt,
                purgedAt = record.purgedAt,
                messageCache = record.messageCache,
                lastProcessedMessageId = null,
                processedMessageCount = 0,
                protocol = DIRECT_PROTOCOL,
                signalPeerUserId = remoteUser.id,
            )
        }

        for (message in thread.messages.drop(record.processedMessageCount)) {
            if (!MessageCachePolicy.shouldProcessAfterLocalHistoryDelete(record, message)) {
                record = record.copy(
                    lastProcessedMessageId = message.id,
                    processedMessageCount = record.processedMessageCount + 1,
                    protocol = DIRECT_PROTOCOL,
                    signalPeerUserId = remoteUser.id,
                )
                continue
            }
            record = when {
                message.deletedForEveryoneAt != null -> record.copy(
                    messageCache = record.messageCache + (
                        message.id to MessageCachePolicy.attachRelayEnvelope(
                            CachedMessageState(
                                attachments = emptyList(),
                                body = "Message deleted",
                                hidden = record.messageCache[message.id]?.hidden ?: false,
                                status = "deleted-everyone",
                            ),
                            message,
                        )
                    ),
                )

                message.editOf != null -> {
                    val existingEditCache = record.messageCache[message.id]
                    when {
                        existingEditCache?.hidden == true -> record
                        message.senderId == identity.id -> record.copy(
                            messageCache = record.messageCache + (
                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                    CachedMessageState(
                                        body = "",
                                        hidden = true,
                                        status = "ok",
                                    ),
                                    message,
                                )
                            ),
                        )
                        message.messageKind != null && message.wireMessage != null -> {
                            try {
                                val opened = StandardsSignalClient.decrypt(
                                    state = signalState,
                                    localUserId = identity.id,
                                    messageKind = message.messageKind,
                                    remoteUserId = message.senderId,
                                    wireMessage = message.wireMessage,
                                )
                                val payload = decodeStandardsPayload(opened.plaintext)
                                signalState = opened.state
                                record.copy(
                                    messageCache = record.messageCache +
                                        (
                                            message.editOf to MessageCachePolicy.mergeCachedStates(
                                                record.messageCache[message.editOf],
                                                CachedMessageState(
                                                    attachments = payload.attachments,
                                                    body = payload.text,
                                                    editedAt = message.createdAt,
                                                    hidden = record.messageCache[message.editOf]?.hidden ?: false,
                                                    status = "ok",
                                                ),
                                            )
                                        ) +
                                        (
                                            message.id to MessageCachePolicy.attachRelayEnvelope(
                                                CachedMessageState(
                                                    body = "",
                                                    hidden = true,
                                                    status = "ok",
                                                ),
                                                message,
                                            )
                                        ),
                                )
                            } catch (error: Exception) {
                                record.copy(
                                    messageCache = record.messageCache + (
                                        message.id to MessageCachePolicy.attachRelayEnvelope(
                                            CachedMessageState(
                                                body = normalizeSignalDecryptionFailure(error),
                                                hidden = true,
                                                status = "invalid",
                                            ),
                                            message,
                                        )
                                    ),
                                )
                            }
                        }
                        else -> record.copy(
                            messageCache = record.messageCache + (
                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                    CachedMessageState(
                                        body = "The Notrus edit event was incomplete.",
                                        hidden = true,
                                        status = "invalid",
                                    ),
                                    message,
                                )
                            ),
                        )
                    }
                }

                MessageCachePolicy.canSkipLocalDecrypt(record.messageCache[message.id]) -> record.copy(
                    messageCache = record.messageCache + (
                        message.id to MessageCachePolicy.attachRelayEnvelope(
                            requireNotNull(record.messageCache[message.id]),
                            message,
                        )
                    ),
                )

                message.senderId == identity.id -> record.copy(
                    messageCache = record.messageCache + (
                        message.id to MessageCachePolicy.attachRelayEnvelope(
                            CachedMessageState(
                                body = normalizeLegacyDisplayBody("Sent from this Android device."),
                                status = "missing-local-state",
                            ),
                            message,
                        )
                    ),
                )

                message.messageKind != null && message.wireMessage != null -> {
                    try {
                        val opened = StandardsSignalClient.decrypt(
                            state = signalState,
                            localUserId = identity.id,
                            messageKind = message.messageKind,
                            remoteUserId = message.senderId,
                            wireMessage = message.wireMessage,
                        )
                        val payload = decodeStandardsPayload(opened.plaintext)
                        signalState = opened.state
                        record.copy(
                            messageCache = record.messageCache + (
                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                    CachedMessageState(
                                        attachments = payload.attachments,
                                        body = payload.text,
                                        status = "ok",
                                    ),
                                    message,
                                )
                            ),
                        )
                    } catch (error: Exception) {
                        record.copy(
                            messageCache = record.messageCache + (
                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                    CachedMessageState(
                                        body = normalizeSignalDecryptionFailure(error),
                                        status = "invalid",
                                    ),
                                    message,
                                )
                            ),
                        )
                    }
                }

                else -> record.copy(
                    messageCache = record.messageCache + (
                        message.id to MessageCachePolicy.attachRelayEnvelope(
                            CachedMessageState(
                                body = normalizeLegacyDisplayBody("The Notrus message was missing its authenticated wire payload."),
                                status = "invalid",
                            ),
                            message,
                        )
                    ),
                )
            }.copy(
                lastProcessedMessageId = message.id,
                processedMessageCount = record.processedMessageCount + 1,
                protocol = DIRECT_PROTOCOL,
                signalPeerUserId = remoteUser.id,
            )
        }

        val updatedIdentity = identity.copy(
            standardsSignalReady = true,
            standardsSignalState = signalState,
        )
        val decryptedMessages = thread.messages.mapNotNull { message ->
            if (message.editOf != null) {
                return@mapNotNull null
            }
            val cached = record.messageCache[message.id]
            if (!MessageCachePolicy.shouldDisplayAfterLocalHistoryDelete(record, message, cached)) {
                null
            } else {
                val deleted = message.deletedForEveryoneAt != null
                val messageStatus = if (deleted) "deleted-everyone" else cached?.status ?: "missing-local-state"
                DecryptedMessage(
                    attachments = if (deleted) emptyList() else cached?.attachments ?: emptyList(),
                    body = if (deleted) {
                        "Message deleted"
                    } else {
                        displayBodyFor(
                            cached = cached,
                            fallback = "Local plaintext is unavailable on this Android device for that Notrus message.",
                        )
                    },
                    createdAt = message.createdAt,
                    editedAt = if (deleted) null else cached?.editedAt,
                    id = message.id,
                    senderId = message.senderId,
                    senderName = participants.firstOrNull { it.id == message.senderId }?.displayName ?: "Unknown user",
                    status = messageStatus,
                    deliveryReceiptSummary = deliveryReceiptSummaryFor(message, thread, participants, identity.id),
                    messageInfoText = messageInfoTextFor(message, thread, participants, identity.id, messageStatus),
                    readReceiptSummary = readReceiptSummaryFor(message, thread, participants, identity.id),
                )
            }
        }

        return MaterializedThread(
            identity = updatedIdentity,
            record = record,
            thread = ConversationThread(
                deliveryCapability = thread.deliveryCapability,
                id = thread.id,
                title = resolveThreadTitle(thread, participants, updatedIdentity.id, record.localTitle),
                mailboxHandle = thread.mailboxHandle,
                protocol = thread.protocol,
                protocolLabel = ProtocolCatalog.label(thread.protocol),
                participants = participants,
                participantIds = thread.participantIds,
                messages = decryptedMessages,
                messageCount = thread.messages.size,
                attachmentCount = thread.attachmentCount,
                callSignals = thread.callSignals,
                lastActivityAt = relayThreadLastActivity(thread),
                supported = true,
                warning = null,
            ),
        )
    }

    private fun materializeStandardsGroupThread(
        thread: RelayThread,
        participants: List<RelayUser>,
        identity: LocalIdentity,
        existingRecord: ConversationThreadRecord?,
    ): MaterializedThread {
        val fanoutCompatible = isMlsFanoutThread(thread)
        var signalState = identity.standardsSignalState
            ?: return MaterializedThread(
                identity = identity,
                record = existingRecord ?: ConversationThreadRecord(protocol = GROUP_PROTOCOL),
                thread = materializeUnsupportedThread(
                    thread = thread,
                    participants = participants,
                    existingRecord = existingRecord,
                    identityId = identity.id,
                    warning = "This Android profile is missing local secure-message state required for MLS-compatible group fanout.",
                ),
            )

        var record = existingRecord ?: ConversationThreadRecord(protocol = GROUP_PROTOCOL)
        if (
            record.processedMessageCount > thread.messages.size ||
            thread.messages.take(record.processedMessageCount).any {
                MessageCachePolicy.shouldRequireCacheForProcessedMessage(record, it, record.messageCache[it.id])
            } ||
            (
                record.processedMessageCount > 0 &&
                    thread.messages.getOrNull(record.processedMessageCount - 1)?.id != record.lastProcessedMessageId
                )
        ) {
            record = ConversationThreadRecord(
                hiddenAt = record.hiddenAt,
                localTitle = record.localTitle,
                mutedAt = record.mutedAt,
                purgedAt = record.purgedAt,
                messageCache = record.messageCache,
                lastProcessedMessageId = null,
                processedMessageCount = 0,
                protocol = GROUP_PROTOCOL,
                signalPeerUserId = null,
            )
        }

        var decodeFailures = 0
        for (message in thread.messages.drop(record.processedMessageCount)) {
            if (!MessageCachePolicy.shouldProcessAfterLocalHistoryDelete(record, message)) {
                record = record.copy(
                    lastProcessedMessageId = message.id,
                    processedMessageCount = record.processedMessageCount + 1,
                    protocol = GROUP_PROTOCOL,
                    signalPeerUserId = null,
                )
                continue
            }
            record = when {
                message.deletedForEveryoneAt != null -> record.copy(
                    messageCache = record.messageCache + (
                        message.id to MessageCachePolicy.attachRelayEnvelope(
                            CachedMessageState(
                                attachments = emptyList(),
                                body = "Message deleted",
                                hidden = record.messageCache[message.id]?.hidden ?: false,
                                status = "deleted-everyone",
                            ),
                            message,
                        )
                    ),
                )

                message.editOf != null -> {
                    val existingEditCache = record.messageCache[message.id]
                    when {
                        existingEditCache?.hidden == true -> record
                        message.senderId == identity.id -> record.copy(
                            messageCache = record.messageCache + (
                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                    CachedMessageState(
                                        body = "",
                                        hidden = true,
                                        status = "ok",
                                    ),
                                    message,
                                )
                            ),
                        )
                        message.messageKind == "mls-application" && !message.wireMessage.isNullOrBlank() -> {
                            val envelope = decodeMlsFanoutEnvelope(message.wireMessage)
                            if (envelope == null || envelope.senderId != message.senderId) {
                                decodeFailures += 1
                                record.copy(
                                    messageCache = record.messageCache + (
                                        message.id to MessageCachePolicy.attachRelayEnvelope(
                                            CachedMessageState(
                                                body = normalizeLegacyDisplayBody("The group edit envelope could not be parsed on Android."),
                                                hidden = true,
                                                status = "invalid",
                                            ),
                                            message,
                                        )
                                    ),
                                )
                            } else {
                                val recipient = envelope.recipients.firstOrNull { it.toUserId == identity.id }
                                if (recipient == null) {
                                    decodeFailures += 1
                                    record.copy(
                                        messageCache = record.messageCache + (
                                            message.id to MessageCachePolicy.attachRelayEnvelope(
                                                CachedMessageState(
                                                    body = normalizeLegacyDisplayBody("This Android device did not receive a recipient envelope for that group edit."),
                                                    hidden = true,
                                                    status = "invalid",
                                                ),
                                                message,
                                            )
                                        ),
                                    )
                                } else {
                                    try {
                                        val opened = StandardsSignalClient.decrypt(
                                            state = signalState,
                                            localUserId = identity.id,
                                            messageKind = recipient.messageKind,
                                            remoteUserId = message.senderId,
                                            wireMessage = recipient.wireMessage,
                                        )
                                        val payload = decodeStandardsPayload(opened.plaintext)
                                        signalState = opened.state
                                        record.copy(
                                            messageCache = record.messageCache +
                                                (
                                                    message.editOf to MessageCachePolicy.mergeCachedStates(
                                                        record.messageCache[message.editOf],
                                                        CachedMessageState(
                                                            attachments = payload.attachments,
                                                            body = payload.text,
                                                            editedAt = message.createdAt,
                                                            hidden = record.messageCache[message.editOf]?.hidden ?: false,
                                                            status = "ok",
                                                        ),
                                                    )
                                                ) +
                                                (
                                                    message.id to MessageCachePolicy.attachRelayEnvelope(
                                                        CachedMessageState(
                                                            body = "",
                                                            hidden = true,
                                                            status = "ok",
                                                        ),
                                                        message,
                                                    )
                                                ),
                                        )
                                    } catch (error: Exception) {
                                        decodeFailures += 1
                                        record.copy(
                                            messageCache = record.messageCache + (
                                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                                    CachedMessageState(
                                                        body = normalizeSignalDecryptionFailure(error),
                                                        hidden = true,
                                                        status = "invalid",
                                                    ),
                                                    message,
                                                )
                                            ),
                                        )
                                    }
                                }
                            }
                        }
                        else -> {
                            decodeFailures += 1
                            record.copy(
                                messageCache = record.messageCache + (
                                    message.id to MessageCachePolicy.attachRelayEnvelope(
                                        CachedMessageState(
                                            body = normalizeLegacyDisplayBody("The group edit event was missing its authenticated envelope payload."),
                                            hidden = true,
                                            status = "invalid",
                                        ),
                                        message,
                                    )
                                ),
                            )
                        }
                    }
                }

                MessageCachePolicy.canSkipLocalDecrypt(record.messageCache[message.id]) -> record.copy(
                    messageCache = record.messageCache + (
                        message.id to MessageCachePolicy.attachRelayEnvelope(
                            requireNotNull(record.messageCache[message.id]),
                            message,
                        )
                    ),
                )

                message.senderId == identity.id -> {
                    record.copy(
                        messageCache = record.messageCache + (
                            message.id to MessageCachePolicy.attachRelayEnvelope(
                                CachedMessageState(
                                    body = normalizeLegacyDisplayBody("Sent from this Android device."),
                                    status = "missing-local-state",
                                ),
                                message,
                            )
                        ),
                    )
                }

                !fanoutCompatible -> {
                    decodeFailures += 1
                    record.copy(
                        messageCache = record.messageCache + (
                            message.id to MessageCachePolicy.attachRelayEnvelope(
                                CachedMessageState(
                                    body = normalizeLegacyDisplayBody("This group uses native MLS envelopes that are not linked into this Android build yet."),
                                    status = "unsupported",
                                ),
                                message,
                            )
                        ),
                    )
                }

                message.messageKind == "mls-application" && !message.wireMessage.isNullOrBlank() -> {
                    val envelope = decodeMlsFanoutEnvelope(message.wireMessage)
                    if (envelope == null || envelope.senderId != message.senderId) {
                        decodeFailures += 1
                        record.copy(
                            messageCache = record.messageCache + (
                                message.id to MessageCachePolicy.attachRelayEnvelope(
                                    CachedMessageState(
                                        body = normalizeLegacyDisplayBody("The group envelope could not be parsed on Android."),
                                        status = "invalid",
                                    ),
                                    message,
                                )
                            ),
                        )
                    } else {
                        val recipient = envelope.recipients.firstOrNull { it.toUserId == identity.id }
                        if (recipient == null) {
                            decodeFailures += 1
                            record.copy(
                                messageCache = record.messageCache + (
                                    message.id to MessageCachePolicy.attachRelayEnvelope(
                                        CachedMessageState(
                                            body = normalizeLegacyDisplayBody("This Android device did not receive a recipient envelope for that group message."),
                                            status = "invalid",
                                        ),
                                        message,
                                    )
                                ),
                            )
                        } else {
                            try {
                                val opened = StandardsSignalClient.decrypt(
                                    state = signalState,
                                    localUserId = identity.id,
                                    messageKind = recipient.messageKind,
                                    remoteUserId = message.senderId,
                                    wireMessage = recipient.wireMessage,
                                )
                                val payload = decodeStandardsPayload(opened.plaintext)
                                signalState = opened.state
                                record.copy(
                                    messageCache = record.messageCache + (
                                        message.id to MessageCachePolicy.attachRelayEnvelope(
                                            CachedMessageState(
                                                attachments = payload.attachments,
                                                body = payload.text,
                                                status = "ok",
                                            ),
                                            message,
                                        )
                                    ),
                                )
                            } catch (error: Exception) {
                                decodeFailures += 1
                                record.copy(
                                    messageCache = record.messageCache + (
                                        message.id to MessageCachePolicy.attachRelayEnvelope(
                                            CachedMessageState(
                                                body = normalizeSignalDecryptionFailure(error),
                                                status = "invalid",
                                            ),
                                            message,
                                        )
                                    ),
                                )
                            }
                        }
                    }
                }

                else -> {
                    decodeFailures += 1
                    record.copy(
                        messageCache = record.messageCache + (
                            message.id to MessageCachePolicy.attachRelayEnvelope(
                                CachedMessageState(
                                    body = normalizeLegacyDisplayBody("The group message was missing its authenticated envelope payload."),
                                    status = "invalid",
                                ),
                                message,
                            )
                        ),
                    )
                }
            }.copy(
                lastProcessedMessageId = message.id,
                processedMessageCount = record.processedMessageCount + 1,
                protocol = GROUP_PROTOCOL,
                signalPeerUserId = null,
            )
        }

        val refreshed = StandardsSignalClient.refreshBundle(signalState)
        val updatedIdentity = identity.copy(
            standardsMlsReady = fanoutCompatible,
            standardsSignalReady = true,
            standardsSignalBundle = refreshed.bundle,
            standardsSignalState = refreshed.state,
        )

        val fallbackMessages = thread.messages.mapNotNull { message ->
            if (message.editOf != null) {
                return@mapNotNull null
            }
            val cached = record.messageCache[message.id]
            if (!MessageCachePolicy.shouldDisplayAfterLocalHistoryDelete(record, message, cached)) {
                null
            } else {
                val deleted = message.deletedForEveryoneAt != null
                val messageStatus = if (deleted) "deleted-everyone" else cached?.status ?: "missing-local-state"
                DecryptedMessage(
                    attachments = if (deleted) emptyList() else cached?.attachments ?: emptyList(),
                    body = if (deleted) {
                        "Message deleted"
                    } else {
                        displayBodyFor(
                            cached = cached,
                            fallback = "Local plaintext unavailable on this Android device for that group message.",
                        )
                    },
                    createdAt = message.createdAt,
                    editedAt = cached?.editedAt,
                    id = message.id,
                    senderId = message.senderId,
                    senderName = participants.firstOrNull { it.id == message.senderId }?.displayName ?: "Unknown user",
                    status = messageStatus,
                    deliveryReceiptSummary = deliveryReceiptSummaryFor(message, thread, participants, identity.id),
                    messageInfoText = messageInfoTextFor(message, thread, participants, identity.id, messageStatus),
                    readReceiptSummary = readReceiptSummaryFor(message, thread, participants, identity.id),
                )
            }
        }

        val warning = when {
            !fanoutCompatible -> "This thread uses native RFC 9420 MLS envelopes that this Android build cannot decrypt yet."
            decodeFailures > 0 -> "One or more group envelopes failed decryption on this Android device."
            else -> null
        }

        return MaterializedThread(
            identity = updatedIdentity,
            record = record,
            thread = ConversationThread(
                deliveryCapability = thread.deliveryCapability,
                id = thread.id,
                title = resolveThreadTitle(thread, participants, updatedIdentity.id, record.localTitle),
                mailboxHandle = thread.mailboxHandle,
                protocol = thread.protocol,
                protocolLabel = ProtocolCatalog.label(thread.protocol),
                participants = participants,
                participantIds = thread.participantIds,
                messages = fallbackMessages,
                messageCount = thread.messages.size,
                attachmentCount = thread.attachmentCount,
                callSignals = thread.callSignals,
                lastActivityAt = relayThreadLastActivity(thread),
                supported = fanoutCompatible,
                warning = warning,
            ),
        )
    }

    private fun isMlsFanoutThread(thread: RelayThread): Boolean {
        if (thread.protocol != GROUP_PROTOCOL) {
            return false
        }
        val bootstrap = thread.mlsBootstrap
        if (bootstrap != null) {
            if (bootstrap.ciphersuite.equals(MLS_FANOUT_CIPHERSUITE, ignoreCase = true)) {
                return true
            }
            if (bootstrap.groupId.startsWith("fanout-signal:", ignoreCase = true)) {
                return true
            }
        }
        return thread.messages.any { message ->
            !message.wireMessage.isNullOrBlank() && decodeMlsFanoutEnvelope(message.wireMessage) != null
        }
    }

    private fun materializeUnsupportedThread(
        thread: RelayThread,
        participants: List<RelayUser>,
        existingRecord: ConversationThreadRecord?,
        identityId: String,
        warning: String? = null,
    ): ConversationThread {
        val fallbackMessages = thread.messages.mapNotNull { message ->
            if (message.editOf != null) {
                return@mapNotNull null
            }
            val cached = existingRecord?.messageCache?.get(message.id)
            if (!MessageCachePolicy.shouldDisplayAfterLocalHistoryDelete(existingRecord, message, cached)) {
                return@mapNotNull null
            }
            val deleted = message.deletedForEveryoneAt != null
            DecryptedMessage(
                attachments = if (deleted) emptyList() else cached?.attachments ?: emptyList(),
                body = if (deleted) {
                    "Message deleted"
                } else {
                    normalizeLegacyDisplayBody(cached?.body?.takeIf(String::isNotBlank) ?: "This thread can be viewed on Android, but only standards direct chats are writable right now.")
                },
                createdAt = message.createdAt,
                editedAt = if (deleted) null else cached?.editedAt,
                id = message.id,
                senderId = message.senderId,
                senderName = participants.firstOrNull { it.id == message.senderId }?.displayName ?: "Unknown user",
                status = if (deleted) "deleted-everyone" else cached?.status ?: "unsupported",
            )
        }
        val finalWarning = warning ?: when (thread.protocol) {
            GROUP_PROTOCOL -> "This group thread is not writable on Android in this build."
            else -> "This thread uses ${ProtocolCatalog.label(thread.protocol)}, which is not writable on Android yet."
        }
        return ConversationThread(
            deliveryCapability = thread.deliveryCapability,
            id = thread.id,
            title = resolveThreadTitle(thread, participants, identityId, existingRecord?.localTitle),
            mailboxHandle = thread.mailboxHandle,
            protocol = thread.protocol,
            protocolLabel = ProtocolCatalog.label(thread.protocol),
            participants = participants,
            participantIds = thread.participantIds,
            messages = fallbackMessages,
            messageCount = thread.messages.size,
            attachmentCount = thread.attachmentCount,
            callSignals = thread.callSignals,
            lastActivityAt = relayThreadLastActivity(thread),
            supported = false,
            warning = finalWarning,
        )
    }

    private fun saveIdentity(identity: LocalIdentity, recoveryRepresentation: String) {
        val catalog = vaultStore.loadCatalog()
        val remaining = catalog.identities.filterNot { it.identity.id == identity.id }
        val record = StoredIdentityRecord(
            identity = identity,
            recoveryRepresentation = recoveryRepresentation,
            savedContacts = emptyList(),
            threadRecords = emptyMap(),
        )
        vaultStore.saveCatalog(
            IdentityCatalog(
                version = 2,
                activeIdentityId = identity.id,
                identities = remaining + record,
            ),
        )
        state = state.copy(
            vaultLocked = false,
            currentIdentity = identity,
            currentDirectoryCode = identity.directoryCode,
            profiles = (remaining + record).map { it.identity },
            onboardingDisplayName = "",
            onboardingUsername = "",
        )
        refreshDeviceInventory(
            catalog = IdentityCatalog(
                version = 2,
                activeIdentityId = identity.id,
                identities = remaining + record,
            ),
            currentDevice = state.currentDevice,
        )
    }

    private fun persistStoredRecord(updatedRecord: StoredIdentityRecord, makeActive: Boolean = true) {
        val catalog = vaultStore.loadCatalog()
        val durableRecord = mergeStoredRecordForPersistence(
            existing = catalog.identities.firstOrNull { it.identity.id == updatedRecord.identity.id },
            incoming = updatedRecord,
        )
        var replaced = false
        val identities = catalog.identities.map { record ->
            if (record.identity.id == durableRecord.identity.id) {
                replaced = true
                durableRecord
            } else {
                record
            }
        }.let { records ->
            if (replaced) records else records + durableRecord
        }
        val nextCatalog = catalog.copy(
            version = maxOf(2, catalog.version),
            activeIdentityId = if (makeActive) durableRecord.identity.id else catalog.activeIdentityId,
            identities = identities,
        )
        vaultStore.saveCatalog(nextCatalog)
        refreshDeviceInventory(
            catalog = nextCatalog,
            currentDevice = state.currentDevice,
        )
    }

    private fun mergeStoredRecordForPersistence(
        existing: StoredIdentityRecord?,
        incoming: StoredIdentityRecord,
    ): StoredIdentityRecord {
        if (existing == null) {
            return incoming
        }
        val mergedThreads = linkedMapOf<String, ConversationThreadRecord>()
        existing.threadRecords.forEach { (threadId, record) -> mergedThreads[threadId] = record }
        incoming.threadRecords.forEach { (threadId, record) ->
            mergedThreads[threadId] = MessageCachePolicy.mergeThreadCaches(
                existing = mergedThreads[threadId],
                incoming = record,
            )
        }
        return incoming.copy(threadRecords = mergedThreads)
    }

    private fun refreshDeviceInventory(
        catalog: IdentityCatalog? = null,
        currentDevice: com.notrus.android.model.DeviceDescriptor? = state.currentDevice,
    ) {
        val effectiveCatalog = catalog ?: runCatching { vaultStore.loadCatalog() }.getOrDefault(IdentityCatalog())
        val vaultInventory = vaultStore.inventorySnapshot()
        val identityAliases = identityProvider.listIdentityAliases()
        val deviceAliases = deviceIdentityProvider.listDeviceAliases()
        val profileIds = effectiveCatalog.identities.associateBy { it.identity.id }

        val profiles = effectiveCatalog.identities
            .map { record ->
                val expectedAliases = identityProvider.expectedAliases(record.identity.id)
                val attachedKinds = identityAliases
                    .filter { it.ownerId == record.identity.id }
                    .map { it.kind }
                    .toSet()
                DeviceInventoryProfile(
                    id = record.identity.id,
                    username = record.identity.username,
                    displayName = record.identity.displayName,
                    createdAt = record.identity.createdAt,
                    directoryCode = record.identity.directoryCode,
                    fingerprint = record.identity.fingerprint,
                    storageMode = record.identity.storageMode,
                    expectedAliases = expectedAliases,
                    missingAliasKinds = listOf("signing", "encryption", "prekey").filterNot(attachedKinds::contains),
                )
            }
            .sortedBy { it.username }

        val aliases = buildList {
            addAll(identityAliases.map { snapshot ->
                snapshot.toInventoryAlias(linkedProfileId = profileIds[snapshot.ownerId]?.identity?.id)
            })
            addAll(deviceAliases.map { snapshot ->
                snapshot.toInventoryAlias(linkedProfileId = null)
            })
        }.sortedWith(compareBy<DeviceInventoryAlias> { it.ownerId ?: "~" }.thenBy { it.alias })

        state = state.copy(
            deviceInventory = LocalDeviceInventory(
                appInstanceId = appInstanceId,
                vaultCatalogPresent = vaultInventory.catalogPresent,
                vaultMasterAlias = vaultInventory.masterKeyAlias,
                vaultMasterAliasPresent = vaultInventory.masterKeyAliasPresent,
                deviceKeyAlias = deviceIdentityProvider.aliasFor(appInstanceId),
                deviceKeyAliasPresent = deviceAliases.any { it.appInstanceId == appInstanceId },
                deviceKeyStorageMode = currentDevice?.storageMode,
                profiles = profiles,
                hardwareAliases = aliases,
            ),
        )
    }

    private fun currentStoredRecord(identityId: String): StoredIdentityRecord? =
        vaultStore.loadCatalog().identities.firstOrNull { it.identity.id == identityId }

    private fun renderProfileCreationError(error: Throwable, attemptedUsername: String): String {
        val baseMessage = error.message?.trim().orEmpty()
        val normalized = baseMessage.lowercase()
        val localProfiles = vaultStore.loadCatalog().identities
            .map { it.identity }
            .sortedBy { it.username }
        val sameUsernameLocal = localProfiles.filter { it.username.equals(attemptedUsername, ignoreCase = true) }
        val profileSummary = localProfiles.joinToString(separator = "; ") { profile ->
            "@${profile.username} (${profile.id})"
        }
        return when {
            normalized.contains("already bound to a different device identity") ||
                normalized.contains("device identity does not match the stored account record") -> {
                val relayConflict = sameUsernameLocal.isEmpty()
                buildString {
                    append(
                        if (relayConflict) {
                            "That username is already registered on the relay by a different account identity."
                        } else if (baseMessage.isNotBlank()) {
                            baseMessage
                        } else {
                            "That username is already bound to a different identity."
                        },
                    )
                    append(" Local profiles on this Android device: ")
                    append(if (profileSummary.isBlank()) "none" else profileSummary)
                    if (sameUsernameLocal.isNotEmpty()) {
                        append(". The same username is already present in your local vault.")
                    }
                }
            }

            baseMessage.isNotBlank() -> baseMessage
            else -> "Unable to create the Android profile."
        }
    }

    private fun resetSignalPeerForFreshDirectChat(identity: LocalIdentity, remoteUserId: String): LocalIdentity {
        val signalState = identity.standardsSignalState ?: return identity
        val resetState = StandardsSignalClient.resetPeer(signalState, remoteUserId)
        val refreshed = StandardsSignalClient.refreshBundle(resetState)
        val updatedIdentity = identity.copy(
            standardsSignalReady = true,
            standardsSignalBundle = refreshed.bundle,
            standardsSignalState = refreshed.state,
        )
        currentStoredRecord(identity.id)?.let { record ->
            persistStoredRecord(record.copy(identity = updatedIdentity))
        }
        state = state.copy(currentIdentity = updatedIdentity)
        return updatedIdentity
    }

    private fun resolveUser(userId: String): RelayUser? {
        val threadUser = state.threads.asSequence()
            .flatMap { it.participants.asSequence() }
            .firstOrNull { it.id == userId }
        return threadUser
            ?: state.directoryResults.firstOrNull { it.id == userId }
            ?: state.contacts.firstOrNull { it.id == userId }
    }

    private fun callRemoteParticipant(thread: ConversationThread, currentUserId: String): RelayUser? =
        thread.participants
            .filter { it.id != currentUserId }
            .singleOrNull()

    private fun callPreflightRejection(
        thread: ConversationThread,
        currentUserId: String,
        remote: RelayUser,
    ): String? {
        val callsHealth = state.relayHealth?.calls
        val trust = contactTrustRecord(remote.id)
        val audioCompatibilityRejection = callAudioCompatibilityRejection()
        return when {
            audioCompatibilityRejection != null -> audioCompatibilityRejection
            !state.callsEnabled -> "Enable voice calls in Settings before starting a call."
            callsHealth?.signalingEnabled != true -> "The selected relay does not advertise call signaling."
            callsHealth.voiceEnabled != true -> "The selected relay does not advertise voice calls."
            thread.participantIds.size != 2 -> "Voice calls are currently limited to one-to-one conversations."
            thread.mailboxHandle.isNullOrBlank() || thread.deliveryCapability.isNullOrBlank() ->
                "This conversation is missing its call signaling route. Sync and try again."
            trust?.blockedAt != null -> "${remote.displayName} is blocked on this Android device. Unblock them before calling."
            trust?.status == "changed" -> "${remote.displayName}'s security number changed. Verify the contact before calling."
            state.callsContactsOnly && state.contacts.none { it.id == remote.id } ->
                "Calls are limited to saved contacts on this Android device."
            state.callsVerifiedOnly && trust?.status != "verified" ->
                "${remote.displayName} must be verified before calls are allowed."
            currentUserId == remote.id -> "You cannot start a call with your own profile."
            else -> null
        }
    }

    private fun callAudioCompatibilityRejection(): String? {
        val compatibility = state.callAudioCompatibility
        return when {
            compatibility.status.startsWith("disabled") -> compatibility.reason
            compatibility.knownCrashRuntime -> compatibility.reason
            compatibility.status == "failed" -> "Calls are currently disabled on this device because the Android audio stack failed diagnostics."
            else -> null
        }
    }

    private fun requireCallAudioSupportedForNativeMedia() {
        callAudioCompatibilityRejection()?.let { reason ->
            error(reason)
        }
    }

    private fun contactTrustRecord(userId: String): AndroidContactTrustRecord? =
        state.contactTrustRecords.firstOrNull { it.userId == userId }

    private fun observeContactTrust(identityId: String, user: RelayUser): List<AndroidContactTrustRecord> {
        val records = loadContactTrustRecords(identityId).toMutableMap()
        records[user.id] = mergedTrustRecord(records[user.id], user)
        return saveContactTrustRecords(identityId, records)
    }

    private fun reconcileContactTrust(
        identityId: String,
        users: List<RelayUser>,
    ): List<AndroidContactTrustRecord> {
        val records = loadContactTrustRecords(identityId).toMutableMap()
        users
            .filter { it.id != identityId }
            .distinctBy { it.id }
            .forEach { user ->
                records[user.id] = mergedTrustRecord(records[user.id], user)
            }
        return saveContactTrustRecords(identityId, records)
    }

    private fun upsertContactTrust(
        identityId: String,
        trustRecord: AndroidContactTrustRecord,
    ): List<AndroidContactTrustRecord> {
        val records = loadContactTrustRecords(identityId).toMutableMap()
        records[trustRecord.userId] = trustRecord
        return saveContactTrustRecords(identityId, records)
    }

    private fun mergedTrustRecord(
        existing: AndroidContactTrustRecord?,
        user: RelayUser,
    ): AndroidContactTrustRecord {
        val observedFingerprint = user.fingerprint.ifBlank { existing?.observedFingerprint ?: "unknown" }
        val observedPrekeyFingerprint = user.prekeyFingerprint ?: existing?.observedPrekeyFingerprint
        val fingerprintChanged = existing != null &&
            existing.observedFingerprint.isNotBlank() &&
            existing.observedFingerprint != "unknown" &&
            observedFingerprint != existing.observedFingerprint
        val trustedMismatch = existing?.trustedFingerprint != null && existing.trustedFingerprint != observedFingerprint
        val trustedPrekeyMismatch = existing?.trustedPrekeyFingerprint != null &&
            observedPrekeyFingerprint != null &&
            existing.trustedPrekeyFingerprint != observedPrekeyFingerprint
        val status = when {
            fingerprintChanged || trustedMismatch || trustedPrekeyMismatch -> "changed"
            existing?.trustedFingerprint == observedFingerprint && !existing.trustedFingerprint.isNullOrBlank() -> "verified"
            else -> "unverified"
        }
        return AndroidContactTrustRecord(
            blockedAt = existing?.blockedAt,
            displayName = user.displayName.ifBlank { existing?.displayName ?: user.username },
            lastReportedAt = existing?.lastReportedAt,
            lastVerifiedAt = existing?.lastVerifiedAt.takeIf { status == "verified" },
            observedFingerprint = observedFingerprint,
            observedPrekeyFingerprint = observedPrekeyFingerprint,
            status = status,
            trustedFingerprint = existing?.trustedFingerprint,
            trustedPrekeyFingerprint = existing?.trustedPrekeyFingerprint,
            userId = user.id,
            username = user.username.ifBlank { existing?.username ?: user.id.take(8) },
        )
    }

    private fun loadContactTrustRecords(identityId: String): Map<String, AndroidContactTrustRecord> {
        val raw = settings.getString(contactTrustStorageKey(identityId), null) ?: return emptyMap()
        return runCatching {
            val json = JSONObject(raw)
            val records = linkedMapOf<String, AndroidContactTrustRecord>()
            val array = json.optJSONArray("records") ?: JSONArray()
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val userId = item.optString("userId").trim()
                if (userId.isBlank()) {
                    continue
                }
                records[userId] = AndroidContactTrustRecord(
                    blockedAt = nullableString(item, "blockedAt"),
                    displayName = item.optString("displayName").ifBlank { item.optString("username").ifBlank { userId.take(8) } },
                    lastReportedAt = nullableString(item, "lastReportedAt"),
                    lastVerifiedAt = nullableString(item, "lastVerifiedAt"),
                    observedFingerprint = item.optString("observedFingerprint").ifBlank { "unknown" },
                    observedPrekeyFingerprint = nullableString(item, "observedPrekeyFingerprint"),
                    status = item.optString("status").ifBlank { "unverified" },
                    trustedFingerprint = nullableString(item, "trustedFingerprint"),
                    trustedPrekeyFingerprint = nullableString(item, "trustedPrekeyFingerprint"),
                    userId = userId,
                    username = item.optString("username").ifBlank { userId.take(8) },
                )
            }
            records
        }.getOrDefault(emptyMap())
    }

    private fun saveContactTrustRecords(
        identityId: String,
        records: Map<String, AndroidContactTrustRecord>,
    ): List<AndroidContactTrustRecord> {
        val sorted = records.values.sortedWith(
            compareBy<AndroidContactTrustRecord> { it.status != "changed" }
                .thenBy { it.blockedAt == null }
                .thenBy { it.username.lowercase() },
        )
        val array = JSONArray()
        sorted.forEach { record ->
            array.put(
                JSONObject()
                    .put("blockedAt", record.blockedAt ?: JSONObject.NULL)
                    .put("displayName", record.displayName)
                    .put("lastReportedAt", record.lastReportedAt ?: JSONObject.NULL)
                    .put("lastVerifiedAt", record.lastVerifiedAt ?: JSONObject.NULL)
                    .put("observedFingerprint", record.observedFingerprint)
                    .put("observedPrekeyFingerprint", record.observedPrekeyFingerprint ?: JSONObject.NULL)
                    .put("status", record.status)
                    .put("trustedFingerprint", record.trustedFingerprint ?: JSONObject.NULL)
                    .put("trustedPrekeyFingerprint", record.trustedPrekeyFingerprint ?: JSONObject.NULL)
                    .put("userId", record.userId)
                    .put("username", record.username),
            )
        }
        settings.edit()
            .putString(contactTrustStorageKey(identityId), JSONObject().put("records", array).toString())
            .apply()
        return sorted
    }

    private fun contactTrustStorageKey(identityId: String): String =
        "$KEY_CONTACT_TRUST_PREFIX$identityId"

    private fun nullableString(json: JSONObject, key: String): String? =
        if (!json.has(key) || json.isNull(key)) {
            null
        } else {
            json.optString(key).trim().takeIf { value ->
                value.isNotBlank() &&
                    !value.equals("null", ignoreCase = true) &&
                    !value.equals("nil", ignoreCase = true)
            }
        }

    private fun hasUsableContactHandle(user: RelayUser): Boolean {
        if (user.contactHandle.isNullOrBlank()) {
            return false
        }
        val expiresAt = user.contactHandleExpiresAt ?: return true
        return runCatching { Instant.parse(expiresAt).isAfter(Instant.now().plusSeconds(15)) }.getOrDefault(true)
    }

    private fun saveResolvedContact(user: RelayUser) {
        val identity = state.currentIdentity ?: return
        val record = currentStoredRecord(identity.id) ?: return
        val updatedContacts = mergeUsers(record.savedContacts, listOf(user))
        persistStoredRecord(record.copy(savedContacts = updatedContacts))
        val contactTrustRecords = observeContactTrust(identity.id, user)
        state = state.copy(
            contacts = updatedContacts,
            directoryResults = mergeUsers(state.directoryResults, listOf(user)),
            contactTrustRecords = contactTrustRecords,
        )
    }

    private suspend fun ensureRoutingUser(identity: LocalIdentity, user: RelayUser): Pair<LocalIdentity, RelayUser> {
        if (hasUsableContactHandle(user)) {
            return identity to user
        }

        val refreshed = relayClient().searchDirectory(user.username)
            .firstOrNull { candidate -> candidate.id == user.id && hasUsableContactHandle(candidate) }
            ?: error("${user.displayName} is missing a current opaque routing handle. Search the username again and try once more.")

        state = state.copy(
            directoryResults = mergeUsers(state.directoryResults, listOf(refreshed)),
            contacts = mergeUsers(state.contacts, listOf(refreshed)),
        )
        return identity to refreshed
    }

    private fun localDirectoryMatches(query: String, currentIdentityId: String): List<RelayUser> {
        if (query.isBlank()) {
            return emptyList()
        }
        val threadUsers = state.threads.asSequence()
            .flatMap { it.participants.asSequence() }
            .toList()
        return mergeUsers(state.contacts, threadUsers, state.directoryResults)
            .filter { it.id != currentIdentityId }
            .filter { matchesDirectoryQuery(it, query) }
    }

    private fun matchesDirectoryQuery(user: RelayUser, query: String): Boolean {
        val trimmed = query.trim()
        if (trimmed.isEmpty()) {
            return true
        }
        val normalized = trimmed.lowercase()
        val compact = trimmed.lowercase().filter { it.isLetterOrDigit() }
        val username = user.username.lowercase()
        val displayName = user.displayName.lowercase()
        val compactUsername = user.username.lowercase().filter { it.isLetterOrDigit() }
        val compactDisplayName = user.displayName.lowercase().filter { it.isLetterOrDigit() }
        val code = trimmed.uppercase().filter { it in "ABCDEF0123456789" }.takeIf { it.length >= 4 }
        return username.contains(normalized) ||
            displayName.contains(normalized) ||
            (code != null && (user.directoryCode == code || user.directoryCode?.startsWith(code) == true)) ||
            (compact.isNotEmpty() && (compactUsername.contains(compact) || compactDisplayName.contains(compact)))
    }

    private suspend fun ensureRegisteredIdentity(identity: LocalIdentity): LocalIdentity {
        var publishable = identity
        identity.standardsSignalState?.let { signalState ->
            val refreshed = StandardsSignalClient.refreshBundle(signalState)
            publishable = identity.copy(
                standardsSignalReady = true,
                standardsSignalBundle = refreshed.bundle,
                standardsSignalState = refreshed.state,
            )
        }
        val registered = relayClient().register(publishable)
        updateRelaySession(registered.session, identityId = publishable.id)
        val updated = mergeRegisteredIdentity(publishable, registered.user)
        if (updated != identity) {
            currentStoredRecord(identity.id)?.let { persistStoredRecord(it.copy(identity = updated)) }
        }
        return updated
    }

    private fun mergeRegisteredIdentity(identity: LocalIdentity, registered: RelayUser): LocalIdentity =
        identity.copy(
            displayName = registered.displayName.ifBlank { identity.displayName },
            directoryCode = registered.directoryCode ?: identity.directoryCode,
            username = registered.username.ifBlank { identity.username },
        )

    private fun relayClient(): RelayClient =
        relayClient(state.relayOriginInput.ifBlank { defaultRemoteRelayOrigin })

    private fun relayClient(origin: String): RelayClient =
        RelayClient(
            origin = origin,
            integrityReport = state.integrityReport,
            appInstanceId = appInstanceId,
            deviceDescriptor = state.currentDevice,
            sessionToken = relaySession?.token,
        )

    private fun updateRelaySession(
        session: com.notrus.android.model.RelaySession?,
        identityId: String? = state.currentIdentity?.id,
    ) {
        relaySession = session
        NotrusNotificationPrefs.saveRelaySession(applicationContext, session)
        identityId?.takeIf { it.isNotBlank() }?.let {
            NotrusNotificationPrefs.saveRelaySessionForIdentity(applicationContext, it, session)
        }
    }

    private fun sessionIsUsable(): Boolean {
        return NotrusNotificationPrefs.sessionIsUsable(relaySession)
    }

    private fun startLiveEventsIfPossible() {
        val keepLive = appInForeground
        if (!keepLive) {
            return
        }
        val identity = state.currentIdentity ?: return
        if (!sessionIsUsable()) {
            return
        }
        startLivePollingIfPossible(identity.id)
        if (liveEventsJob?.isActive == true) {
            return
        }

        val identityId = identity.id
        liveEventsJob = viewModelScope.launch {
            var backoffMs = 1_200L
            while (isActive && appInForeground && state.currentIdentity?.id == identityId) {
                val activeIdentity = state.currentIdentity ?: break
                try {
                    liveEventsConnected = false
                    relayClient().streamEvents(
                        onConnected = { liveEventsConnected = true },
                    ) { _, threadId ->
                        if (appInForeground) {
                            scheduleLiveSync(threadId)
                        }
                    }
                    liveEventsConnected = false
                    backoffMs = 1_200L
                } catch (_: Exception) {
                    liveEventsConnected = false
                    if (
                        !isActive ||
                        !appInForeground ||
                        state.currentIdentity?.id != activeIdentity.id
                    ) {
                        break
                    }
                    if (appInForeground) {
                        scheduleLiveSync(null)
                    }
                    delay(backoffMs)
                    backoffMs = (backoffMs * 2).coerceAtMost(15_000L)
                }
            }
        }
    }

    private fun stopLiveEvents() {
        liveEventsJob?.cancel()
        liveEventsJob = null
        liveEventsConnected = false
        livePollingJob?.cancel()
        livePollingJob = null
        liveSyncDebounceJob?.cancel()
        liveSyncDebounceJob = null
        liveSyncInFlight = false
        liveSyncFollowUpThreadId = null
    }

    private fun startLivePollingIfPossible(identityId: String) {
        if (livePollingJob?.isActive == true) {
            return
        }
        livePollingJob = viewModelScope.launch {
            delay(250L)
            while (isActive && appInForeground && state.currentIdentity?.id == identityId) {
                val shouldPoll = state.activeCall != null || (!liveEventsConnected && state.callsEnabled)
                if (shouldPoll) {
                    scheduleLiveSync(state.selectedThreadId)
                }
                val intervalMs = when {
                    state.activeCall != null && state.privacyModeEnabled -> 1_500L
                    state.activeCall != null -> 900L
                    !liveEventsConnected && state.callsEnabled && state.privacyModeEnabled -> 4_000L
                    !liveEventsConnected && state.callsEnabled -> 2_500L
                    else -> 8_000L
                }
                delay(intervalMs)
            }
        }
    }

    private fun scheduleLiveSync(preferredThreadId: String?) {
        if (liveSyncInFlight) {
            liveSyncFollowUpThreadId = preferredThreadId ?: state.selectedThreadId
            return
        }
        liveSyncDebounceJob?.cancel()
        liveSyncDebounceJob = viewModelScope.launch {
            val callSensitive = state.callsEnabled || state.activeCall != null
            delay(
                when {
                    callSensitive -> 25L
                    state.privacyModeEnabled -> PRIVACY_MODE_LIVE_SYNC_DEBOUNCE_MS
                    else -> NORMAL_MODE_LIVE_SYNC_DEBOUNCE_MS
                },
            )
            val identity = state.currentIdentity ?: return@launch
            liveSyncInFlight = true
            try {
                registerAndSync(
                    identity = identity,
                    preferredThreadId = preferredThreadId ?: state.selectedThreadId,
                    presentation = SyncPresentation.Silent,
                )
            } finally {
                liveSyncInFlight = false
                val followUpThreadId = liveSyncFollowUpThreadId
                liveSyncFollowUpThreadId = null
                if (
                    followUpThreadId != null &&
                    appInForeground &&
                    state.currentIdentity?.id == identity.id
                ) {
                    scheduleLiveSync(followUpThreadId)
                }
            }
        }
    }

    private fun scheduleBackgroundSecurityRefresh() {
        val now = System.currentTimeMillis()
        if (backgroundSecurityRefreshJob?.isActive == true) {
            return
        }
        if (now - lastBackgroundSecurityRefreshAtMs < BACKGROUND_SECURITY_REFRESH_INTERVAL_MS) {
            return
        }
        backgroundSecurityRefreshJob = viewModelScope.launch {
            val identity = state.currentIdentity ?: return@launch
            if (!sessionIsUsable()) {
                return@launch
            }
            runCatching {
                val client = relayClient()
                val transparencySnapshot = client.transparency()
                val securitySnapshot = client.securityDevices()
                val transparency = TransparencyVerifier.verify(
                    relayOrigin = RelayClient.validateOrigin(state.relayOriginInput),
                    entryCount = transparencySnapshot.entryCount ?: transparencySnapshot.transparencyEntries.size,
                    entries = transparencySnapshot.transparencyEntries,
                    expectedHead = transparencySnapshot.transparencyHead,
                    expectedSignature = transparencySnapshot.transparencySignature,
                    signer = transparencySnapshot.transparencySigner,
                    pinnedHeads = loadTransparencyPins(),
                    pinnedSignerKeys = loadTransparencySignerPins(),
                    witnessOrigins = witnessOrigins(),
                    fetchWitness = { witnessOrigin, relayOrigin ->
                        client.fetchWitnessHead(witnessOrigin, relayOrigin)
                    },
                )
                persistTransparencyPinIfNeeded(transparency)
                if (state.currentIdentity?.id == identity.id) {
                    state = state.copy(
                        transparency = transparency,
                        transparencyResetAvailable = canResetTransparencyTrust(transparency),
                        linkedDeviceEvents = securitySnapshot.deviceEvents,
                        linkedDevices = securitySnapshot.devices,
                    )
                    lastBackgroundSecurityRefreshAtMs = System.currentTimeMillis()
                }
            }
        }
    }

    private suspend fun applyPrivacyDelayIfEnabled(kind: PrivacyDelayKind) {
        if (!state.privacyModeEnabled) {
            return
        }
        val delayWindow = when (kind) {
            PrivacyDelayKind.Sync -> 250L..900L
            PrivacyDelayKind.Interactive -> 120L..420L
            PrivacyDelayKind.Delivery -> 150L..500L
        }
        delay(Random.nextLong(from = delayWindow.first, until = delayWindow.last + 1))
    }

    private suspend fun bootstrapRelaySession(identity: LocalIdentity): LocalIdentity {
        val registration = relayClient().register(identity)
        updateRelaySession(registration.session, identityId = identity.id)
        state = state.copy(
            currentDirectoryCode = registration.user.directoryCode ?: state.currentDirectoryCode,
            linkedDeviceEvents = registration.deviceEvents,
            linkedDevices = registration.devices,
        )
        return mergeRegisteredIdentity(identity, registration.user)
    }

    private suspend fun relayClientAndHealth(): Pair<RelayClient, com.notrus.android.model.RelayHealth> {
        val currentOrigin = RelayClient.validateOrigin(state.relayOriginInput.ifBlank { defaultRemoteRelayOrigin })
        val primary = relayClient(currentOrigin)
        return runCatching { primary to primary.health() }
            .recoverCatching { error ->
                if (!isBootstrapLocalRelay(currentOrigin) || defaultRemoteRelayOrigin.isBlank()) {
                    throw error
                }
                val fallbackOrigin = RelayClient.validateOrigin(defaultRemoteRelayOrigin)
                val fallbackClient = relayClient(fallbackOrigin)
                val fallbackHealth = fallbackClient.health()
                settings.edit().putString(KEY_RELAY_ORIGIN, fallbackOrigin).apply()
                state = state.copy(
                    relayOriginInput = fallbackOrigin,
                    statusMessage = "Switched Android to the HTTPS relay.",
                    errorMessage = null,
                )
                fallbackClient to fallbackHealth
            }
            .getOrThrow()
    }

    private fun mergeUsers(vararg lists: List<RelayUser>): List<RelayUser> {
        val merged = linkedMapOf<String, RelayUser>()
        lists.forEach { users ->
            users.forEach { user ->
                val existing = merged[user.id]
                merged[user.id] = if (existing == null) {
                    user
                } else {
                    existing.copy(
                        username = user.username.ifBlank { existing.username },
                        displayName = user.displayName.ifBlank { existing.displayName },
                        contactHandle = user.contactHandle ?: existing.contactHandle,
                        contactHandleExpiresAt = user.contactHandleExpiresAt ?: existing.contactHandleExpiresAt,
                        directoryCode = user.directoryCode ?: existing.directoryCode,
                        fingerprint = user.fingerprint.ifBlank { existing.fingerprint },
                        createdAt = user.createdAt.ifBlank { existing.createdAt },
                        updatedAt = user.updatedAt ?: existing.updatedAt,
                        mlsKeyPackage = user.mlsKeyPackage ?: existing.mlsKeyPackage,
                        prekeyCreatedAt = user.prekeyCreatedAt ?: existing.prekeyCreatedAt,
                        prekeyFingerprint = user.prekeyFingerprint ?: existing.prekeyFingerprint,
                        prekeyPublicJwk = user.prekeyPublicJwk ?: existing.prekeyPublicJwk,
                        prekeySignature = user.prekeySignature ?: existing.prekeySignature,
                        signingPublicJwk = user.signingPublicJwk ?: existing.signingPublicJwk,
                        encryptionPublicJwk = user.encryptionPublicJwk ?: existing.encryptionPublicJwk,
                        signalBundle = user.signalBundle ?: existing.signalBundle,
                    )
                }
            }
        }
        return merged.values.sortedBy { it.username.lowercase() }
    }

    private fun resolveThreadTitle(
        thread: RelayThread,
        participants: List<RelayUser>,
        identityId: String,
        localTitle: String? = null,
    ): String {
        if (!localTitle.isNullOrBlank()) {
            return localTitle
        }
        if (thread.title.isNotBlank()) {
            return thread.title
        }
        val remoteNames = participants.filter { it.id != identityId }.map { it.displayName.ifBlank { it.username } }
        return remoteNames.joinToString(", ").ifBlank { thread.id }
    }

    private fun relayThreadLastActivity(thread: RelayThread): String =
        thread.messages.lastOrNull()?.createdAt ?: thread.createdAt

    private fun placeholderUser(userId: String): RelayUser =
        RelayUser(
            id = userId,
            username = userId.take(8),
            displayName = "Unknown user",
            fingerprint = "unknown",
            createdAt = Instant.EPOCH.toString(),
        )

    private fun resolveAttachmentDraft(uri: Uri): LocalAttachmentDraft {
        val resolver = applicationContext.contentResolver
        var displayName = "attachment.bin"
        var byteLength = -1L
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIndex >= 0) {
                        displayName = cursor.getString(nameIndex) ?: displayName
                    }
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) {
                        byteLength = cursor.getLong(sizeIndex)
                    }
                }
            }
        val mediaType = resolver.getType(uri).orEmpty().ifBlank { "application/octet-stream" }
        if (byteLength > AttachmentCrypto.MaxAttachmentSizeBytes) {
            error("Android attachments are limited to ${AttachmentCrypto.MaxAttachmentSizeBytes / (1024 * 1024)} MB per file.")
        }

        return LocalAttachmentDraft(
            id = UUID.randomUUID().toString().lowercase(),
            byteLength = byteLength.coerceAtLeast(0L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
            fileName = AttachmentCrypto.sanitizeFileName(displayName),
            mediaType = mediaType,
            uri = uri.toString(),
        )
    }

    private fun readAttachmentBytes(uri: Uri, expectedName: String, maxBytes: Int = Int.MAX_VALUE): ByteArray {
        val bytes = applicationContext.contentResolver.openInputStream(uri)?.use { stream ->
            stream.readBytes()
        } ?: error("Android could not open $expectedName.")
        if (bytes.size > maxBytes) {
            error("$expectedName exceeds Android's ${maxBytes / (1024 * 1024)} MB inline attachment compatibility limit.")
        }
        return bytes
    }

    private fun encodeStandardsPayload(payload: StandardsMessagePayload): String {
        val attachments = JSONArray()
        payload.attachments.forEach { reference ->
            attachments.put(
                JSONObject()
                    .put("attachmentKey", reference.attachmentKey)
                    .put("byteLength", reference.byteLength)
                    .put("fileName", reference.fileName)
                    .put("id", reference.id)
                    .put("mediaType", reference.mediaType)
                    .put("sha256", reference.sha256)
            )
        }
        return JSONObject()
            .put("attachments", attachments)
            .put("text", payload.text)
            .put("version", 1)
            .toString()
    }

    private fun encodeMlsFanoutEnvelope(envelope: MlsFanoutEnvelope): String {
        val recipients = JSONArray()
        envelope.recipients.forEach { recipient ->
            recipients.put(
                JSONObject()
                    .put("messageKind", recipient.messageKind)
                    .put("toUserId", recipient.toUserId)
                    .put("wireMessage", recipient.wireMessage),
            )
        }
        return JSONObject()
            .put("format", envelope.format)
            .put("senderId", envelope.senderId)
            .put("version", envelope.version)
            .put("recipients", recipients)
            .toString()
    }

    private fun decodeMlsFanoutEnvelope(wireMessage: String?): MlsFanoutEnvelope? {
        if (wireMessage.isNullOrBlank()) {
            return null
        }
        val json = runCatching { JSONObject(wireMessage) }.getOrNull() ?: return null
        if (!json.optString("format").equals(MLS_FANOUT_FORMAT, ignoreCase = false)) {
            return null
        }
        val senderId = json.optString("senderId").trim()
        if (senderId.isBlank()) {
            return null
        }
        val version = json.optInt("version", 0)
        if (version != 1) {
            return null
        }
        val recipients = mutableListOf<MlsFanoutRecipientEnvelope>()
        val recipientArray = json.optJSONArray("recipients") ?: JSONArray()
        for (index in 0 until recipientArray.length()) {
            val recipient = recipientArray.optJSONObject(index) ?: continue
            val messageKind = recipient.optString("messageKind").trim()
            val toUserId = recipient.optString("toUserId").trim()
            val recipientWire = recipient.optString("wireMessage").trim()
            if (messageKind.isBlank() || toUserId.isBlank() || recipientWire.isBlank()) {
                continue
            }
            recipients += MlsFanoutRecipientEnvelope(
                messageKind = messageKind,
                toUserId = toUserId,
                wireMessage = recipientWire,
            )
        }
        if (recipients.isEmpty()) {
            return null
        }
        return MlsFanoutEnvelope(
            format = MLS_FANOUT_FORMAT,
            senderId = senderId,
            version = version,
            recipients = recipients,
        )
    }

    private fun decodeStandardsPayload(plaintext: String): StandardsMessagePayload {
        val normalizedLegacy = normalizeLegacyDisplayBody(plaintext)
        val envelope = runCatching { JSONObject(plaintext) }.getOrNull()
            ?: return StandardsMessagePayload(attachments = emptyList(), text = normalizedLegacy)
        if (envelope.optInt("version", 0) != 1) {
            return StandardsMessagePayload(attachments = emptyList(), text = normalizedLegacy)
        }

        val text = envelope.optString("text", "")
        val attachments = buildList {
            val array = envelope.optJSONArray("attachments") ?: JSONArray()
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val id = item.optString("id").trim()
                val attachmentKey = item.optString("attachmentKey").trim()
                val fileName = item.optString("fileName").trim()
                val mediaType = item.optString("mediaType").trim()
                val sha256 = item.optString("sha256").trim()
                if (id.isBlank() || attachmentKey.isBlank() || fileName.isBlank() || mediaType.isBlank() || sha256.isBlank()) {
                    continue
                }
                add(
                    SecureAttachmentReference(
                        attachmentKey = attachmentKey,
                        byteLength = item.optInt("byteLength", 0).coerceAtLeast(0),
                        fileName = fileName,
                        id = id,
                        mediaType = mediaType,
                        sha256 = sha256,
                    )
                )
            }
        }

        return StandardsMessagePayload(
            attachments = attachments,
            text = text,
        )
    }

    private fun normalizeSignalDecryptionFailure(error: Throwable): String {
        val message = error.message?.trim().orEmpty()
        val normalized = message.lowercase()
        return when {
            normalized.contains("counter") ||
                normalized.contains("duplicate") ||
                normalized.contains("chain key") ->
                "This secure message could not be opened with the current local session history. Send a new message to re-establish the session."

            normalized.contains("no session") ||
                normalized.contains("missing session") ->
                "This secure session is out of sync on this device. Send a new message to re-establish encryption state."

            normalized.contains("prekey") ->
                "The sender must publish fresh prekeys before this device can open that secure message."

            message.isNotBlank() -> normalizeLegacyDisplayBody(message)
            else -> "Android could not decrypt that secure message."
        }
    }

    private fun normalizeSignalSendFailure(error: Throwable): String {
        val message = error.message?.trim().orEmpty()
        val normalized = message.lowercase()
        return when {
            normalized.contains("prekey") ->
                "This contact needs to open Notrus once to refresh secure messaging keys, then sending can continue."

            normalized.contains("no session") ||
                normalized.contains("missing session") ->
                "This secure session is out of sync. Use Reset secure session from the chat menu, then try again."

            normalized.contains("untrusted identity") ->
                "This contact's security number changed. Verify the contact in Security before sending again."

            message.isNotBlank() -> normalizeLegacyDisplayBody(message)
            else -> "Android could not send that secure message."
        }
    }

    private fun normalizeLegacyDisplayBody(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return raw
        }

        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            runCatching {
                val json = JSONObject(trimmed)
                val text = json.optString("text").ifBlank {
                    json.optString("body").ifBlank {
                        json.optString("message")
                    }
                }
                if (text.isNotBlank()) {
                    return text
                }
            }
        }

        val explicitText = listOf(
            "\"text\":\"",
            "text=",
            "text:",
        ).firstNotNullOfOrNull { marker ->
            extractLegacyField(trimmed, marker)
        }
        if (!explicitText.isNullOrBlank()) {
            return explicitText
        }

        return trimmed
    }

    private fun extractLegacyField(source: String, marker: String): String? {
        val start = source.indexOf(marker)
        if (start < 0) {
            return null
        }
        val valueStart = start + marker.length
        val terminators = listOf(", attachments", ", version", ", cover", ", epochCommit", ", padding", "\",", ")", "}")
        val valueEnd = terminators
            .map { terminator -> source.indexOf(terminator, startIndex = valueStart) }
            .filter { it >= 0 }
            .minOrNull()
            ?: source.length
        return source.substring(valueStart, valueEnd)
            .trim()
            .trim('"')
    }

    private fun displayBodyFor(cached: CachedMessageState?, fallback: String): String =
        cached?.body?.takeIf(String::isNotBlank)
            ?: attachmentOnlyLabel(cached?.attachments.orEmpty())
            ?: fallback

    private fun attachmentOnlyLabel(attachments: List<SecureAttachmentReference>): String? =
        when (attachments.size) {
            0 -> null
            1 -> attachments.first().fileName.ifBlank { "Attachment" }
            else -> "${attachments.size} attachments"
        }

    private fun deviceActionPayload(
        action: String,
        createdAt: String,
        signerDeviceId: String,
        targetDeviceId: String,
        userId: String,
    ): String =
        """{"action":"$action","createdAt":"$createdAt","signerDeviceId":"$signerDeviceId","targetDeviceId":"$targetDeviceId","userId":"$userId"}"""

    private suspend fun authorizeSensitiveOperation(
        activity: FragmentActivity,
        reason: String,
        maxAgeMs: Long = 120_000L,
    ): Boolean {
        val now = System.currentTimeMillis()
        if (maxAgeMs > 0 && now - lastSensitiveAuthAtMs <= maxAgeMs) {
            return true
        }
        if (!BiometricGate.isAvailable(activity)) {
            state = state.copy(
                errorMessage = "This Android device requires biometric or device-credential confirmation for that action.",
            )
            return false
        }
        val approved = BiometricGate.authenticate(
            activity = activity,
            executor = activity.mainExecutor,
            title = "Authorize sensitive action",
            subtitle = reason,
        )
        if (!approved) {
            state = state.copy(errorMessage = "Sensitive action cancelled.")
            return false
        }
        lastSensitiveAuthAtMs = now
        return true
    }

    private fun witnessOrigins(): List<String> =
        state.witnessOriginsInput
            .split(',', '\n')
            .map { it.trim().trimEnd('/') }
            .filter { it.isNotEmpty() }

    private fun loadTransparencyPins(): Map<String, String> {
        return loadPinnedMap(KEY_TRANSPARENCY_PINS)
    }

    private fun loadTransparencySignerPins(): Map<String, String> {
        return loadPinnedMap(KEY_TRANSPARENCY_SIGNER_PINS)
    }

    private fun loadPinnedMap(key: String): Map<String, String> {
        val raw = settings.getString(key, null) ?: return emptyMap()
        return runCatching {
            val json = JSONObject(raw)
            json.keys().asSequence().associateWith { key -> json.optString(key) }
                .filterValues { value -> value.isNotBlank() }
        }.getOrDefault(emptyMap())
    }

    private fun persistTransparencyPinIfNeeded(result: com.notrus.android.model.TransparencyVerificationResult) {
        val head = result.head ?: return
        if (!result.chainValid) {
            return
        }
        val relayOrigin = RelayClient.validateOrigin(state.relayOriginInput)
        val pins = loadTransparencyPins().toMutableMap()
        pins[relayOrigin] = head
        val editor = settings.edit()
        editor.putString(KEY_TRANSPARENCY_PINS, JSONObject(pins as Map<*, *>).toString())

        result.signerKeyId?.let { signerKeyId ->
            val signerPins = loadTransparencySignerPins().toMutableMap()
            signerPins[relayOrigin] = signerKeyId
            editor.putString(KEY_TRANSPARENCY_SIGNER_PINS, JSONObject(signerPins as Map<*, *>).toString())
        }

        editor.apply()
    }

    private fun clearPinnedValue(key: String, relayOrigin: String) {
        val updated = loadPinnedMap(key).toMutableMap().apply {
            remove(relayOrigin)
        }
        val editor = settings.edit()
        if (updated.isEmpty()) {
            editor.remove(key)
        } else {
            editor.putString(key, JSONObject(updated as Map<*, *>).toString())
        }
        editor.apply()
    }

    private fun bootstrapRelayOrigin(storedOrigin: String?): String {
        val trimmed = storedOrigin?.trim().orEmpty()
        if (trimmed.isBlank()) {
            return defaultRemoteRelayOrigin
        }
        return if (isBootstrapLocalRelay(trimmed)) defaultRemoteRelayOrigin else trimmed
    }

    private fun isBootstrapLocalRelay(origin: String): Boolean =
        BOOTSTRAP_LOCAL_RELAY_ORIGINS.contains(origin.trim().trimEnd('/'))

    private fun canResetTransparencyTrust(result: com.notrus.android.model.TransparencyVerificationResult): Boolean {
        if (result.chainValid || result.warnings.isEmpty()) {
            return false
        }
        return result.warnings.all { warning ->
            warning.contains("previously pinned", ignoreCase = true) ||
                warning.contains("changed its transparency signing key", ignoreCase = true)
        }
    }

    private fun transparencyBlockMessage(context: String): String =
        if (state.transparencyResetAvailable) {
            "Transparency verification needs attention $context. Reset transparency trust for this relay, then sync again."
        } else {
            "Transparency verification needs attention $context."
        }

    override fun onCleared() {
        stopLiveEvents()
        super.onCleared()
    }

    companion object {
        private const val DefaultStatusMessage = "Android native client ready."
        private const val KEY_PRIVACY_MODE_ENABLED = "privacy_mode_enabled"
        private const val KEY_VISUAL_EFFECTS_ENABLED = "visual_effects_enabled"
        private const val KEY_HAPTIC_FEEDBACK_ENABLED = "haptic_feedback_enabled"
        private const val KEY_COLOR_THEME_PRESET = "color_theme_preset"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_CALLS_ENABLED = "calls_enabled"
        private const val KEY_CALLS_CONTACTS_ONLY = "calls_contacts_only"
        private const val KEY_CALLS_VERIFIED_ONLY = "calls_verified_only"
        private const val KEY_CALLS_FORCE_TURN_IN_PRIVACY_MODE = "calls_force_turn_in_privacy_mode"
        private const val KEY_CALL_RINGTONE_ENABLED = "call_ringtone_enabled"
        private const val KEY_CALLS_EXPERIMENTAL_AUDIO_OVERRIDE = "calls_experimental_audio_override"
        private const val KEY_CALL_AUDIO_DIAGNOSTICS_PASSED = "call_audio_diagnostics_passed"
        private const val KEY_LAST_CALL_AUDIO_FAILURE = "last_call_audio_failure"
        private const val CALL_MEDIA_CONNECT_TIMEOUT_MS = 18_000L
        private const val CALL_AUDIO_ROUTE_SETTLE_MS = 3_000L
        private const val CALL_AUDIO_ROUTE_SETTLE_RETRY_MS = 350L
        private const val KEY_SEND_READ_RECEIPTS_TO_OTHERS = "send_read_receipts_to_others"
        private const val KEY_SHOW_READ_RECEIPTS_FROM_OTHERS = "show_read_receipts_from_others"
        private const val KEY_CONTACT_TRUST_PREFIX = "contact_trust_"
        private const val KEY_RELAY_ORIGIN = "relay_origin"
        private const val KEY_TRANSPARENCY_PINS = "transparency_pins"
        private const val KEY_TRANSPARENCY_SIGNER_PINS = "transparency_signer_pins"
        private const val KEY_WITNESS_ORIGINS = "witness_origins"

        private fun isLowRamDevice(context: Context): Boolean {
            val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            return manager?.isLowRamDevice == true
        }
    }
}

private data class MaterializedThread(
    val identity: LocalIdentity,
    val record: ConversationThreadRecord,
    val thread: ConversationThread,
)

private fun HardwareAliasSnapshot.toInventoryAlias(linkedProfileId: String?): DeviceInventoryAlias =
    DeviceInventoryAlias(
        alias = alias,
        ownerId = ownerId,
        kind = kind,
        storageMode = storageMode,
        linkedProfileId = linkedProfileId,
    )

private fun DeviceAliasSnapshot.toInventoryAlias(linkedProfileId: String?): DeviceInventoryAlias =
    DeviceInventoryAlias(
        alias = alias,
        ownerId = appInstanceId,
        kind = "device-management",
        storageMode = storageMode,
        linkedProfileId = linkedProfileId,
    )

private fun String.isRingRtcTransportKind(): Boolean =
    this == "call-offer" ||
        this == "call-answer" ||
        this == "call-ice-candidate" ||
        this == "call-opaque"
