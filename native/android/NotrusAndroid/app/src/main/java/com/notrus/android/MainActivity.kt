package com.notrus.android

import android.Manifest
import android.app.KeyguardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.compose.runtime.SideEffect
import androidx.lifecycle.lifecycleScope
import com.notrus.android.notifications.NotrusNotificationCenter
import com.notrus.android.ui.NotrusAndroidApp
import com.notrus.android.ui.NotrusViewModel
import com.notrus.android.ui.theme.NotrusAndroidTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    private val viewModel: NotrusViewModel by viewModels()
    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            viewModel.onNotificationPermissionResult(granted)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        clearLockScreenWindowMode()
        setContent {
            NotrusAndroidTheme(
                themeKey = viewModel.state.colorThemePreset,
                themeModeKey = viewModel.state.themeMode,
            ) {
                SideEffect {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    clearLockScreenWindowMode()
                }
                NotrusAndroidApp(
                    state = viewModel.state,
                    viewModel = viewModel,
                    activity = this,
                )
            }
        }
        handleLaunchIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        enforceLockedDevicePrivacy()
        viewModel.onAppForegroundChanged(true)
        requestNotificationPermissionIfNeeded()
    }

    override fun onResume() {
        super.onResume()
        enforceLockedDevicePrivacy()
    }

    override fun onPause() {
        enforceLockedDevicePrivacy()
        super.onPause()
    }

    override fun onStop() {
        enforceLockedDevicePrivacy()
        viewModel.onAppForegroundChanged(false)
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    private fun handleLaunchIntent(intent: Intent?) {
        val incoming = intent ?: return
        val callId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_CALL_ID)
        val launchedForCall = !callId.isNullOrBlank()
        clearLockScreenWindowMode()
        val callAction = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_CALL_ACTION)
        if (callAction != null) {
            viewModel.handleCallNotificationAction(
                action = callAction,
                callId = callId,
                threadId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_THREAD_ID),
                identityId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID),
            )
            if (
                incoming.getBooleanExtra(NotrusNotificationCenter.EXTRA_RESTRICTED_CALL_SURFACE, false) &&
                callAction == NotrusNotificationCenter.ACTION_CALL_DECLINE
            ) {
                lifecycleScope.launch {
                    delay(1_200L)
                    finishAndRemoveTask()
                }
            }
        } else if (launchedForCall) {
            viewModel.openCallFromNotification(
                callId = callId,
                threadId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_THREAD_ID),
                identityId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID),
            )
        } else {
            viewModel.openThreadFromNotification(
                threadId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_THREAD_ID),
                identityId = incoming.getStringExtra(NotrusNotificationCenter.EXTRA_IDENTITY_ID),
            )
        }
    }

    private fun clearLockScreenWindowMode() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(false)
            setTurnScreenOn(false)
        }
        window.clearFlags(
            WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON,
        )
    }

    private fun enforceLockedDevicePrivacy() {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        clearLockScreenWindowMode()
        val keyguard = getSystemService(KeyguardManager::class.java)
        if (keyguard?.isKeyguardLocked == true || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1 && keyguard?.isDeviceLocked == true)) {
            viewModel.lockForDeviceLock()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        if (!viewModel.state.notificationsEnabled) {
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}
