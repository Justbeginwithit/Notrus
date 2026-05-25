package com.notrus.android.notifications

import android.app.Notification
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.notrus.android.MainActivity
import java.time.Instant

class NotrusCallService : Service() {
    override fun onCreate() {
        super.onCreate()
        NotrusNotificationCenter.ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        val callId = intent?.getStringExtra(NotrusNotificationCenter.EXTRA_CALL_ID).orEmpty()
        if (callId.isBlank()) {
            stopSelf()
            return START_NOT_STICKY
        }
        val connectedAt = intent?.getStringExtra(EXTRA_CONNECTED_AT)
        val startedAt = intent?.getStringExtra(EXTRA_STARTED_AT)
        ServiceCompat.startForeground(
            this,
            NotrusNotificationCenter.callNotificationId(callId),
            buildNotification(
                callId = callId,
                threadId = intent?.getStringExtra(NotrusNotificationCenter.EXTRA_THREAD_ID).orEmpty(),
                identityId = intent?.getStringExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID),
                remoteName = intent?.getStringExtra(EXTRA_REMOTE_NAME).orEmpty().ifBlank { "Notrus call" },
                status = intent?.getStringExtra(EXTRA_STATUS).orEmpty().ifBlank { "Call signaling active" },
                startedAt = startedAt,
                connectedAt = connectedAt,
            ),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
        )
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun buildNotification(
        callId: String,
        threadId: String,
        identityId: String?,
        remoteName: String,
        status: String,
        startedAt: String?,
        connectedAt: String?,
    ): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(NotrusNotificationCenter.EXTRA_CALL_ID, callId)
            putExtra(NotrusNotificationCenter.EXTRA_THREAD_ID, threadId)
            if (identityId != null) {
                putExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID, identityId)
            }
        }
        val endIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(NotrusNotificationCenter.EXTRA_CALL_ID, callId)
            putExtra(NotrusNotificationCenter.EXTRA_THREAD_ID, threadId)
            putExtra(NotrusNotificationCenter.EXTRA_CALL_ACTION, NotrusNotificationCenter.ACTION_CALL_END)
            if (identityId != null) {
                putExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID, identityId)
            }
        }
        val builder = NotificationCompat.Builder(this, NotrusNotificationCenter.CHANNEL_CALLS)
            .setSmallIcon(android.R.drawable.stat_sys_phone_call)
            .setContentTitle(remoteName)
            .setContentText(status)
            .setContentIntent(
                android.app.PendingIntent.getActivity(
                    this,
                    "open:$callId".hashCode(),
                    openIntent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
                ),
            )
            .addAction(
                android.R.drawable.sym_call_missed,
                "End",
                android.app.PendingIntent.getActivity(
                    this,
                    "end:$callId".hashCode(),
                    endIntent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
                ),
            )
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)

        val connectedAtMillis = callTimestampMillis(connectedAt)
        val startedAtMillis = callTimestampMillis(startedAt)
        if (connectedAtMillis != null) {
            builder
                .setWhen(connectedAtMillis)
                .setShowWhen(true)
                .setUsesChronometer(true)
        } else if (startedAtMillis != null) {
            builder
                .setWhen(startedAtMillis)
                .setShowWhen(true)
        }
        return builder.build()
    }

    companion object {
        private const val ACTION_START = "com.notrus.android.calls.START"
        private const val ACTION_STOP = "com.notrus.android.calls.STOP"
        private const val EXTRA_REMOTE_NAME = "notrus_call_remote_name"
        private const val EXTRA_STATUS = "notrus_call_status"
        private const val EXTRA_STARTED_AT = "notrus_call_started_at"
        private const val EXTRA_CONNECTED_AT = "notrus_call_connected_at"

        fun start(
            context: Context,
            callId: String,
            threadId: String,
            identityId: String?,
            remoteName: String,
            status: String,
            startedAt: String?,
            connectedAt: String?,
        ) {
            val intent = Intent(context, NotrusCallService::class.java).apply {
                action = ACTION_START
                putExtra(NotrusNotificationCenter.EXTRA_CALL_ID, callId)
                putExtra(NotrusNotificationCenter.EXTRA_THREAD_ID, threadId)
                putExtra(EXTRA_REMOTE_NAME, remoteName)
                putExtra(EXTRA_STATUS, status)
                putExtra(EXTRA_STARTED_AT, startedAt)
                putExtra(EXTRA_CONNECTED_AT, connectedAt)
                if (identityId != null) {
                    putExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID, identityId)
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ContextCompat.startForegroundService(context, intent)
            } else {
                context.startService(intent)
            }
        }

        private fun callTimestampMillis(value: String?): Long? =
            value
                ?.takeIf { it.isNotBlank() }
                ?.let { timestamp -> runCatching { Instant.parse(timestamp).toEpochMilli() }.getOrNull() }

        fun stop(context: Context) {
            context.stopService(Intent(context, NotrusCallService::class.java))
        }
    }
}
