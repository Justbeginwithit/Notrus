package com.notrus.android

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.notrus.android.notifications.NotrusNotificationCenter
import com.notrus.android.ui.theme.NotrusAndroidTheme

class IncomingCallActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        configureLockScreenWindow()
        intent.getStringExtra(NotrusNotificationCenter.EXTRA_CALL_ACTION)?.let { action ->
            forwardCallAction(action)
            return
        }
        setContent {
            NotrusAndroidTheme {
                IncomingCallScreen(
                    callerName = intent.getStringExtra(NotrusNotificationCenter.EXTRA_CALLER_LABEL)
                        ?.takeIf { it.isNotBlank() }
                        ?: "Notrus call",
                    hiddenCaller = intent.getBooleanExtra(NotrusNotificationCenter.EXTRA_CALLER_HIDDEN, false),
                    onAnswer = {
                        forwardCallAction(NotrusNotificationCenter.ACTION_CALL_ANSWER)
                    },
                    onDecline = {
                        forwardCallAction(NotrusNotificationCenter.ACTION_CALL_DECLINE)
                    },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    private fun configureLockScreenWindow() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }
        window.addFlags(
            WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or
                WindowManager.LayoutParams.FLAG_SECURE,
        )
    }

    private fun forwardCallAction(action: String?) {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_NEW_TASK
            putExtra(NotrusNotificationCenter.EXTRA_THREAD_ID, intent.getStringExtra(NotrusNotificationCenter.EXTRA_THREAD_ID))
            putExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID, intent.getStringExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID))
            putExtra(NotrusNotificationCenter.EXTRA_CALL_ID, intent.getStringExtra(NotrusNotificationCenter.EXTRA_CALL_ID))
            if (action != null) {
                putExtra(NotrusNotificationCenter.EXTRA_CALL_ACTION, action)
            }
            putExtra(NotrusNotificationCenter.EXTRA_RESTRICTED_CALL_SURFACE, true)
        }
        startActivity(launchIntent)
        finishAndRemoveTask()
    }
}

@Composable
private fun IncomingCallScreen(
    callerName: String,
    hiddenCaller: Boolean,
    onAnswer: () -> Unit,
    onDecline: () -> Unit,
) {
    val label = if (hiddenCaller) "Incoming Notrus call" else callerName
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(
                        MaterialTheme.colorScheme.surface,
                        MaterialTheme.colorScheme.surfaceVariant,
                    ),
                ),
            )
            .padding(28.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Surface(
                modifier = Modifier.size(96.dp),
                shape = CircleShape,
                color = MaterialTheme.colorScheme.primaryContainer,
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = label.firstOrNull()?.uppercaseChar()?.toString() ?: "N",
                        style = MaterialTheme.typography.displaySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                }
            }
            Spacer(Modifier.height(24.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Encrypted voice call",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(44.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(28.dp)) {
                Button(
                    onClick = onDecline,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFC83A3A)),
                    modifier = Modifier.size(72.dp),
                ) {
                    Icon(Icons.Filled.CallEnd, contentDescription = "Decline")
                }
                Button(
                    onClick = onAnswer,
                    shape = CircleShape,
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF2E8B57)),
                    modifier = Modifier.size(72.dp),
                ) {
                    Icon(Icons.Filled.Call, contentDescription = "Answer")
                }
            }
        }
    }
}
