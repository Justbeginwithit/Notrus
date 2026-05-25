package com.notrus.android.notifications

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import com.notrus.android.BuildConfig
import com.notrus.android.model.ActiveCallState
import com.notrus.android.model.CallDirection
import com.notrus.android.model.CallPhase
import com.notrus.android.relay.RelayClient
import com.notrus.android.security.DeviceIdentityProvider
import com.notrus.android.security.DeviceRiskSignals
import com.notrus.android.security.VaultStore
import java.time.Instant
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class NotrusNotificationService : Service() {
    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(serviceJob + Dispatchers.IO)
    private var eventJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        NotrusNotificationCenter.ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val preferences = NotrusNotificationPrefs.notificationPreferences(this)
        if (!preferences.enabled || !preferences.realtimeEnabled) {
            stopSelf()
            return START_NOT_STICKY
        }

        ServiceCompat.startForeground(
            this,
            NotrusNotificationCenter.SERVICE_NOTIFICATION_ID,
            NotrusNotificationCenter.buildServiceNotification(this),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
        )
        NotrusBackgroundSyncWorker.schedulePeriodic(this)
        NotrusBackgroundSyncWorker.scheduleRolling(this)
        NotrusBackgroundSyncWorker.enqueueImmediate(this)

        if (eventJob?.isActive != true) {
            eventJob = serviceScope.launch {
                runAuthenticatedEventLoop()
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        if (NotrusNotificationPrefs.notificationPreferences(this).enabled) {
            NotrusBackgroundSyncWorker.enqueueImmediate(this)
            NotrusBackgroundSyncWorker.scheduleRolling(this)
        }
    }

    override fun onDestroy() {
        eventJob?.cancel()
        serviceJob.cancel()
        runCatching {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private suspend fun runAuthenticatedEventLoop() {
        val appContext = applicationContext
        val vaultStore = VaultStore(appContext)
        val deviceIdentityProvider = DeviceIdentityProvider()
        var backoffMs = 1_500L

        while (serviceScope.coroutineContext.isActive) {
            val preferences = NotrusNotificationPrefs.notificationPreferences(appContext)
            if (!preferences.enabled || !preferences.realtimeEnabled) {
                break
            }

            try {
                val catalog = vaultStore.loadCatalog()
                val activeIdentity = catalog.identities
                    .firstOrNull { it.identity.id == catalog.activeIdentityId }
                    ?.identity
                    ?: catalog.identities.firstOrNull()?.identity

                if (activeIdentity == null) {
                    delay(30_000L)
                    continue
                }

                val session = NotrusNotificationPrefs.loadRelaySessionForIdentity(appContext, activeIdentity.id)
                    ?: NotrusNotificationPrefs.loadRelaySession(appContext)
                if (!NotrusNotificationPrefs.sessionIsUsable(session)) {
                    NotrusBackgroundSyncWorker.enqueueImmediate(appContext)
                    delay(8_000L)
                    continue
                }

                val appInstanceId = NotrusNotificationPrefs.appInstanceId(appContext)
                val device = deviceIdentityProvider.descriptor(appContext, appInstanceId)
                val client = RelayClient(
                    origin = readRelayOrigin(appContext),
                    integrityReport = DeviceRiskSignals.capture(appContext),
                    appInstanceId = appInstanceId,
                    deviceDescriptor = device,
                    sessionToken = session?.token,
                )
                runCatching {
                    client.registerNotificationWakeup(
                        mode = "foreground-sse-v1",
                        platform = "android",
                        registrationId = NotrusNotificationPrefs.wakeupRegistrationId(appContext, device.id),
                    )
                }

                client.streamEvents { _, _ ->
                    serviceScope.launch {
                        postImmediateCallNotifications(appContext)
                    }
                    NotrusBackgroundSyncWorker.enqueueImmediate(appContext)
                }
                backoffMs = 1_500L
            } catch (_: Exception) {
                NotrusBackgroundSyncWorker.enqueueImmediate(appContext)
                delay(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(30_000L)
            }
        }
    }

    private fun readRelayOrigin(context: Context): String {
        val settings = context.getSharedPreferences("notrus_settings", Context.MODE_PRIVATE)
        val configured = settings.getString(NotrusNotificationPrefs.KEY_RELAY_ORIGIN, null)?.trim().orEmpty()
        val candidate = if (configured.isBlank()) BuildConfig.DEFAULT_RELAY_ORIGIN else configured
        return RelayClient.validateOrigin(candidate)
    }

    private suspend fun postImmediateCallNotifications(context: Context) {
        val appContext = context.applicationContext
        val preferences = NotrusNotificationPrefs.notificationPreferences(appContext)
        if (!preferences.enabled) {
            return
        }
        val vaultStore = VaultStore(appContext)
        val deviceIdentityProvider = DeviceIdentityProvider()
        val catalog = runCatching { vaultStore.loadCatalog() }.getOrNull() ?: return
        val activeRecord = catalog.identities
            .firstOrNull { it.identity.id == catalog.activeIdentityId }
            ?: catalog.identities.firstOrNull()
            ?: return
        val identity = activeRecord.identity
        val session = NotrusNotificationPrefs.loadRelaySessionForIdentity(appContext, identity.id)
            ?: NotrusNotificationPrefs.loadRelaySession(appContext)
        if (!NotrusNotificationPrefs.sessionIsUsable(session)) {
            return
        }
        val appInstanceId = NotrusNotificationPrefs.appInstanceId(appContext)
        val client = RelayClient(
            origin = readRelayOrigin(appContext),
            integrityReport = DeviceRiskSignals.capture(appContext),
            appInstanceId = appInstanceId,
            deviceDescriptor = deviceIdentityProvider.descriptor(appContext, appInstanceId),
            sessionToken = session?.token,
        )
        val sync = runCatching { client.sync() }.getOrNull() ?: return
        val usersById = sync.users.associateBy { it.id }
        val seenCallIds = NotrusNotificationPrefs.loadSeenCallIds(appContext, identity.id)
        val privacyModeEnabled = appContext
            .getSharedPreferences("notrus_settings", Context.MODE_PRIVATE)
            .getBoolean(NotrusNotificationPrefs.KEY_PRIVACY_MODE_ENABLED, false)
        sync.threads.forEach { thread ->
            val latestIncomingOffer = thread.callSignals
                .groupBy { it.callId }
                .values
                .mapNotNull { signalsForCall -> signalsForCall.maxByOrNull { it.createdAt } }
                .filter { it.kind == "call-offer" }
                .filter { it.senderId != identity.id }
                .filterNot { seenCallIds.contains(it.callId) }
                .filterNot { signal ->
                    runCatching { Instant.parse(signal.createdAt) }
                        .getOrNull()
                        ?.let { Instant.now().minusSeconds(45).isAfter(it) }
                        ?: false
                }
                .maxByOrNull { it.createdAt }
                ?: return@forEach
            val localThread = activeRecord.threadRecords[thread.id]
            if (localThread?.mutedAt != null) {
                seenCallIds.add(latestIncomingOffer.callId)
                return@forEach
            }
            val remote = usersById[latestIncomingOffer.senderId]
            val remoteName = remote?.displayName?.ifBlank { remote.username }
                ?: remote?.username
                ?: "Notrus call"
            val call = ActiveCallState(
                callId = latestIncomingOffer.callId,
                threadId = thread.id,
                remoteUserId = latestIncomingOffer.senderId,
                remoteName = remoteName,
                direction = CallDirection.Incoming,
                phase = CallPhase.Incoming,
                startedAt = latestIncomingOffer.createdAt,
                updatedAt = latestIncomingOffer.createdAt,
                mediaStatus = "Incoming encrypted voice call.",
                routingStatus = "Incoming encrypted call offer.",
            )
            val posted = NotrusNotificationCenter.postCallNotification(
                context = appContext,
                settings = preferences,
                privacyModeEnabled = privacyModeEnabled,
                identityId = identity.id,
                call = call,
                allowFullScreenIntent = true,
            )
            if (posted) {
                seenCallIds.add(latestIncomingOffer.callId)
            }
        }
        NotrusNotificationPrefs.saveSeenCallIds(appContext, identity.id, seenCallIds)
    }

    companion object {
        fun startIfAllowed(context: Context) {
            val appContext = context.applicationContext
            val preferences = NotrusNotificationPrefs.notificationPreferences(appContext)
            if (!preferences.enabled || !preferences.realtimeEnabled) {
                stop(appContext)
                return
            }
            NotrusNotificationCenter.ensureChannels(appContext)
            val intent = Intent(appContext, NotrusNotificationService::class.java)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    appContext.startForegroundService(intent)
                } else {
                    appContext.startService(intent)
                }
            }.onFailure {
                NotrusBackgroundSyncWorker.enqueueImmediate(appContext)
                NotrusBackgroundSyncWorker.schedulePeriodic(appContext)
                NotrusBackgroundSyncWorker.scheduleRolling(appContext)
            }
        }

        fun stop(context: Context) {
            val appContext = context.applicationContext
            runCatching {
                appContext.stopService(Intent(appContext, NotrusNotificationService::class.java))
            }
        }
    }
}
