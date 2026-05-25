package com.notrus.android.notifications

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.notrus.android.IncomingCallActivity
import com.notrus.android.MainActivity
import com.notrus.android.model.ActiveCallState
import com.notrus.android.model.CallPhase
import com.notrus.android.model.NotificationContentVisibility
import com.notrus.android.model.NotificationLockscreenVisibility
import java.time.Instant

data class ThreadNotificationPayload(
    val identityId: String,
    val threadId: String,
    val senderName: String?,
    val messagePreview: String?,
    val messageCount: Int,
    val messageIds: List<String>,
    val isGroup: Boolean,
)

object NotrusNotificationCenter {
    const val CHANNEL_MESSAGES = "notrus_messages_v1"
    const val CHANNEL_CALLS = "notrus_calls_v1"
    const val CHANNEL_BACKGROUND_SERVICE = "notrus_background_service_v1"
    const val EXTRA_THREAD_ID = "notrus_notification_thread_id"
    const val EXTRA_IDENTITY_ID = "notrus_notification_identity_id"
    const val EXTRA_CALL_ID = "notrus_notification_call_id"
    const val EXTRA_CALL_ACTION = "notrus_notification_call_action"
    const val EXTRA_CALLER_LABEL = "notrus_notification_caller_label"
    const val EXTRA_CALLER_HIDDEN = "notrus_notification_caller_hidden"
    const val EXTRA_RESTRICTED_CALL_SURFACE = "notrus_restricted_call_surface"
    const val ACTION_CALL_ANSWER = "answer"
    const val ACTION_CALL_DECLINE = "decline"
    const val ACTION_CALL_END = "end"
    const val SERVICE_NOTIFICATION_ID = 18_412
    const val CALL_SERVICE_NOTIFICATION_ID = 18_413

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return
        }
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_MESSAGES) == null) {
            val channel = NotificationChannel(
                CHANNEL_MESSAGES,
                "Notrus messages",
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = "Background secure-message notifications."
                enableVibration(true)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            }
            manager.createNotificationChannel(channel)
        }
        if (manager.getNotificationChannel(CHANNEL_CALLS) == null) {
            val channel = NotificationChannel(
                CHANNEL_CALLS,
                "Notrus calls",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "Incoming, outgoing, and ongoing encrypted-call notifications."
                enableVibration(true)
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            }
            manager.createNotificationChannel(channel)
        }
        if (manager.getNotificationChannel(CHANNEL_BACKGROUND_SERVICE) == null) {
            val serviceChannel = NotificationChannel(
                CHANNEL_BACKGROUND_SERVICE,
                "Notrus background delivery",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Keeps secure-message wake-up delivery active in the background."
                setShowBadge(false)
                lockscreenVisibility = android.app.Notification.VISIBILITY_SECRET
            }
            manager.createNotificationChannel(serviceChannel)
        }
    }

    fun postThreadNotification(
        context: Context,
        settings: NotrusNotificationPreferences,
        privacyModeEnabled: Boolean,
        payload: ThreadNotificationPayload,
    ): Boolean {
        if (!settings.enabled) {
            return false
        }
        if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) {
            return false
        }
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        ensureChannels(context)
        val contentVisibility = NotificationContentVisibility.fromKey(settings.contentVisibility)
        val lockscreenVisibility = NotificationLockscreenVisibility.fromKey(settings.lockscreenVisibility)
        val effectiveVisibility = if (privacyModeEnabled && !settings.privacyModeOverride) {
            NotificationContentVisibility.Hidden
        } else {
            contentVisibility
        }
        val (title, body) = renderNotificationText(
            visibility = effectiveVisibility,
            senderName = payload.senderName,
            messagePreview = payload.messagePreview,
            messageCount = payload.messageCount,
            isGroup = payload.isGroup,
            groupPreviewEnabled = settings.groupPreviewEnabled,
        )

        val launchIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_THREAD_ID, payload.threadId)
            putExtra(EXTRA_IDENTITY_ID, payload.identityId)
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            payload.threadId.hashCode(),
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(
                when (lockscreenVisibility) {
                    NotificationLockscreenVisibility.Secret -> NotificationCompat.VISIBILITY_SECRET
                    NotificationLockscreenVisibility.Private -> NotificationCompat.VISIBILITY_PRIVATE
                    NotificationLockscreenVisibility.Public -> NotificationCompat.VISIBILITY_PUBLIC
                },
            )
            .setOnlyAlertOnce(true)
            .setNumber(payload.messageCount)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)

        if (!settings.soundEnabled && !settings.vibrationEnabled) {
            builder.setSilent(true)
        } else if (!settings.soundEnabled) {
            builder.setSilent(true)
            builder.setVibrate(longArrayOf(0L, 160L, 120L, 160L))
        } else if (!settings.vibrationEnabled) {
            builder.setVibrate(longArrayOf(0L))
        }

        NotificationManagerCompat.from(context).notify(notificationId(payload), builder.build())
        return true
    }

    fun postCallNotification(
        context: Context,
        settings: NotrusNotificationPreferences,
        privacyModeEnabled: Boolean,
        identityId: String?,
        call: ActiveCallState,
        missed: Boolean = false,
        allowFullScreenIntent: Boolean = false,
    ): Boolean {
        if (!settings.enabled) {
            return false
        }
        if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) {
            return false
        }
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        ensureChannels(context)
        val contentVisibility = NotificationContentVisibility.fromKey(settings.contentVisibility)
        val lockscreenVisibility = NotificationLockscreenVisibility.fromKey(settings.lockscreenVisibility)
        val effectiveVisibility = if (privacyModeEnabled && !settings.privacyModeOverride) {
            NotificationContentVisibility.Hidden
        } else {
            contentVisibility
        }
        val showName = effectiveVisibility != NotificationContentVisibility.Hidden
        val contactLabel = if (showName) call.remoteName else "Notrus call"
        val title = when {
            missed -> if (showName) "Missed call from $contactLabel" else "Missed Notrus call"
            call.phase == CallPhase.Incoming -> if (showName) "Incoming call from $contactLabel" else "Incoming Notrus call"
            call.phase == CallPhase.SignalingReady -> if (showName) "Active call with $contactLabel" else "Active Notrus call"
            call.phase == CallPhase.Failed -> "Call failed"
            call.phase == CallPhase.TimedOut -> "Call timed out"
            else -> if (showName) "Calling $contactLabel" else "Notrus call"
        }
        val body = when {
            missed -> "Open Notrus to view call history."
            call.phase == CallPhase.Incoming -> "Answer or decline the encrypted voice call."
            call.phase == CallPhase.PermissionDenied -> "Microphone permission is required."
            else -> call.routingStatus
        }
        val contentIntent = callIntent(
            context = context,
            requestCode = "open:${call.callId}".hashCode(),
            threadId = call.threadId,
            identityId = identityId,
            callId = call.callId,
            callerLabel = contactLabel,
            callerHidden = !showName,
            action = null,
            restricted = call.phase == CallPhase.Incoming && !missed,
        )
        val builder = NotificationCompat.Builder(context, CHANNEL_CALLS)
            .setSmallIcon(android.R.drawable.stat_sys_phone_call)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(contentIntent)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(missed || call.phase == CallPhase.Failed || call.phase == CallPhase.TimedOut || call.phase == CallPhase.Ended)
            .setOngoing(call.phase == CallPhase.SignalingReady || call.phase == CallPhase.Calling || call.phase == CallPhase.Ringing)
            .setOnlyAlertOnce(call.phase != CallPhase.Incoming)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(
                when (lockscreenVisibility) {
                    NotificationLockscreenVisibility.Secret -> NotificationCompat.VISIBILITY_SECRET
                    NotificationLockscreenVisibility.Private -> NotificationCompat.VISIBILITY_PRIVATE
                    NotificationLockscreenVisibility.Public -> NotificationCompat.VISIBILITY_PUBLIC
                },
            )

        val connectedAtMillis = callTimestampMillis(call.connectedAt)
        val startedAtMillis = callTimestampMillis(call.startedAt)
        if (call.phase == CallPhase.SignalingReady && connectedAtMillis != null) {
            builder
                .setWhen(connectedAtMillis)
                .setShowWhen(true)
                .setUsesChronometer(true)
        } else if (startedAtMillis != null) {
            builder
                .setWhen(startedAtMillis)
                .setShowWhen(true)
                .setUsesChronometer(false)
        }

        if (call.phase == CallPhase.Incoming && !missed) {
            builder.addAction(
                android.R.drawable.sym_call_incoming,
                "Answer",
                callIntent(context, "answer:${call.callId}".hashCode(), call.threadId, identityId, call.callId, contactLabel, !showName, ACTION_CALL_ANSWER, restricted = true),
            )
            builder.addAction(
                android.R.drawable.sym_call_missed,
                "Decline",
                callIntent(context, "decline:${call.callId}".hashCode(), call.threadId, identityId, call.callId, contactLabel, !showName, ACTION_CALL_DECLINE, restricted = true),
            )
            if (
                allowFullScreenIntent &&
                settings.backgroundCallPresentation == NotrusNotificationPrefs.CALL_PRESENTATION_FULLSCREEN
            ) {
                builder.setFullScreenIntent(
                    callIntent(
                        context,
                        "fullscreen:${call.callId}".hashCode(),
                        call.threadId,
                        identityId,
                        call.callId,
                        contactLabel,
                        !showName,
                        null,
                        restricted = true,
                    ),
                    true,
                )
            }
        } else if (!missed && call.phase !in setOf(CallPhase.Ended, CallPhase.Failed, CallPhase.TimedOut, CallPhase.PermissionDenied)) {
            builder.addAction(
                android.R.drawable.sym_call_missed,
                "End",
                callIntent(context, "end:${call.callId}".hashCode(), call.threadId, identityId, call.callId, contactLabel, !showName, ACTION_CALL_END),
            )
        }

        if (call.phase != CallPhase.Incoming || missed) {
            builder.setSilent(true)
            builder.setVibrate(longArrayOf(0L))
        } else if (!settings.soundEnabled && !settings.vibrationEnabled) {
            builder.setSilent(true)
        } else if (!settings.soundEnabled) {
            builder.setSilent(true)
            builder.setVibrate(longArrayOf(0L, 180L, 130L, 180L))
        } else if (!settings.vibrationEnabled) {
            builder.setVibrate(longArrayOf(0L))
        }

        NotificationManagerCompat.from(context).notify(callNotificationId(call.callId), builder.build())
        return true
    }

    fun cancelCallNotification(context: Context, callId: String) {
        NotificationManagerCompat.from(context).cancel(callNotificationId(callId))
    }

    fun buildServiceNotification(context: Context): Notification {
        ensureChannels(context)
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            SERVICE_NOTIFICATION_ID,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(context, CHANNEL_BACKGROUND_SERVICE)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("Notrus background delivery")
            .setContentText("Listening for secure-message wake-ups.")
            .setContentIntent(pendingIntent)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .build()
    }

    private fun notificationId(payload: ThreadNotificationPayload): Int =
        "${payload.identityId}:${payload.threadId}".hashCode()

    fun callNotificationId(callId: String): Int =
        "call:$callId".hashCode()

    private fun callTimestampMillis(value: String?): Long? =
        value
            ?.takeIf { it.isNotBlank() }
            ?.let { timestamp -> runCatching { Instant.parse(timestamp).toEpochMilli() }.getOrNull() }

    private fun callIntent(
        context: Context,
        requestCode: Int,
        threadId: String,
        identityId: String?,
        callId: String,
        callerLabel: String,
        callerHidden: Boolean,
        action: String?,
        restricted: Boolean = false,
    ): PendingIntent {
        val target = if (restricted) IncomingCallActivity::class.java else MainActivity::class.java
        val launchIntent = Intent(context, target).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_NEW_TASK
            putExtra(EXTRA_THREAD_ID, threadId)
            putExtra(EXTRA_CALL_ID, callId)
            putExtra(EXTRA_CALLER_LABEL, callerLabel)
            putExtra(EXTRA_CALLER_HIDDEN, callerHidden)
            if (restricted) {
                putExtra(EXTRA_RESTRICTED_CALL_SURFACE, true)
            }
            if (identityId != null) {
                putExtra(EXTRA_IDENTITY_ID, identityId)
            }
            if (action != null) {
                putExtra(EXTRA_CALL_ACTION, action)
            }
        }
        return PendingIntent.getActivity(
            context,
            requestCode,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun renderNotificationText(
        visibility: NotificationContentVisibility,
        senderName: String?,
        messagePreview: String?,
        messageCount: Int,
        isGroup: Boolean,
        groupPreviewEnabled: Boolean,
    ): Pair<String, String> {
        val sender = senderName?.trim().takeUnless { it.isNullOrBlank() } ?: "a contact"
        val effectivePreview = if (isGroup && !groupPreviewEnabled) null else messagePreview?.trim().takeIf { !it.isNullOrBlank() }
        val countSuffix = if (messageCount > 1) " ($messageCount)" else ""
        return when (visibility) {
            NotificationContentVisibility.Hidden -> "New secure message$countSuffix" to "Open Notrus to read."
            NotificationContentVisibility.SenderOnly ->
                "New message from $sender$countSuffix" to "Open Notrus to read."

            NotificationContentVisibility.FullPreview -> {
                val fallback = if (effectivePreview == null) "Open Notrus to read." else effectivePreview
                "New message from $sender$countSuffix" to fallback
            }
        }
    }
}
