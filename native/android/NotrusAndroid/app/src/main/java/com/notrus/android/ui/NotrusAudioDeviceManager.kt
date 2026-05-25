package com.notrus.android.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Build
import androidx.core.content.ContextCompat
import java.util.Locale

class NotrusAudioDeviceManager(
    context: Context,
) {
    private val appContext = context.applicationContext
    private var focusRequest: AudioFocusRequest? = null

    fun startVoiceSession(speakerEnabled: Boolean, onAudioFocusLost: () -> Unit) {
        val audioManager = audioManager()
        val attributes = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
            .build()
        val request = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
            .setAudioAttributes(attributes)
            .setAcceptsDelayedFocusGain(false)
            .setOnAudioFocusChangeListener { focusChange ->
                if (focusChange == AudioManager.AUDIOFOCUS_LOSS) {
                    onAudioFocusLost()
                }
            }
            .build()
        focusRequest?.let(audioManager::abandonAudioFocusRequest)
        focusRequest = request
        val focusResult = audioManager.requestAudioFocus(request)
        if (focusResult != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) {
            error("Android audio focus was not granted for the call.")
        }
        audioManager.mode = AudioManager.MODE_IN_COMMUNICATION
        applyRoute(speakerEnabled)
    }

    @SuppressLint("MissingPermission")
    fun applyRoute(speakerEnabled: Boolean) {
        val audioManager = audioManager()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val preferredTypes = if (speakerEnabled) {
                listOf(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER)
            } else {
                buildList {
                    add(AudioDeviceInfo.TYPE_WIRED_HEADSET)
                    add(AudioDeviceInfo.TYPE_WIRED_HEADPHONES)
                    add(AudioDeviceInfo.TYPE_USB_HEADSET)
                    add(AudioDeviceInfo.TYPE_BUILTIN_EARPIECE)
                    if (hasBluetoothConnectPermission() && !isKnownBluetoothFragileDevice()) {
                        add(0, AudioDeviceInfo.TYPE_BLUETOOTH_A2DP)
                        add(0, AudioDeviceInfo.TYPE_BLUETOOTH_SCO)
                    }
                }
            }
            val devices = runCatching { audioManager.availableCommunicationDevices }.getOrDefault(emptyList())
            val targetDevice = preferredTypes.asSequence()
                .mapNotNull { type -> devices.firstOrNull { it.type == type } }
                .firstOrNull()
            if (targetDevice != null) {
                val routed = audioManager.setCommunicationDevice(targetDevice)
                if (!routed && !speakerEnabled) {
                    audioManager.clearCommunicationDevice()
                }
            } else if (!speakerEnabled) {
                audioManager.clearCommunicationDevice()
            }
        } else {
            @Suppress("DEPRECATION")
            audioManager.isSpeakerphoneOn = speakerEnabled
            @Suppress("DEPRECATION")
            if (!speakerEnabled &&
                audioManager.isBluetoothScoAvailableOffCall &&
                hasBluetoothConnectPermission() &&
                !isKnownBluetoothFragileDevice()
            ) {
                runCatching {
                    audioManager.startBluetoothSco()
                    audioManager.isBluetoothScoOn = true
                }
            }
        }
    }

    fun stopVoiceSession() {
        val audioManager = audioManager()
        focusRequest?.let(audioManager::abandonAudioFocusRequest)
        focusRequest = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            audioManager.clearCommunicationDevice()
        } else {
            @Suppress("DEPRECATION")
            audioManager.isSpeakerphoneOn = false
            @Suppress("DEPRECATION")
            runCatching {
                audioManager.isBluetoothScoOn = false
                audioManager.stopBluetoothSco()
            }
        }
        audioManager.mode = AudioManager.MODE_NORMAL
    }

    private fun hasBluetoothConnectPermission(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||
            ContextCompat.checkSelfPermission(appContext, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED

    private fun isKnownBluetoothFragileDevice(): Boolean {
        val manufacturer = Build.MANUFACTURER.orEmpty().lowercase(Locale.US)
        val brand = Build.BRAND.orEmpty().lowercase(Locale.US)
        return manufacturer in setOf("xiaomi", "redmi", "poco") ||
            brand in setOf("xiaomi", "redmi", "poco")
    }

    private fun audioManager(): AudioManager =
        appContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager
}
