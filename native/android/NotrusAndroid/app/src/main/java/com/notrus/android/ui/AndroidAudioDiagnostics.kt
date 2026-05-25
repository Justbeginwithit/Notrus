package com.notrus.android.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.ToneGenerator
import android.os.Build
import androidx.core.content.ContextCompat
import com.notrus.android.BuildConfig
import com.notrus.android.model.AudioDiagnosticStep
import com.notrus.android.model.AudioDiagnosticsReport
import com.notrus.android.model.CallAudioCompatibility
import java.time.Instant
import kotlin.math.PI
import kotlin.math.max
import kotlin.math.sin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

class AndroidAudioDiagnostics(
    context: Context,
) {
    private val appContext = context.applicationContext

    fun compatibility(
        experimentalOverride: Boolean,
        diagnosticsPassed: Boolean,
    ): CallAudioCompatibility {
        val knownCrashRuntime = isKnownXiaomiWebRtcCrashRuntime()
        return when {
            knownCrashRuntime -> CallAudioCompatibility(
                status = "disabled-known-ringrtc-crash",
                reason = if (experimentalOverride && BuildConfig.DEBUG) {
                    "Unsafe native call diagnostics are enabled, but normal calls stay disabled on this Xiaomi/POCO Android ${Build.VERSION.RELEASE} firmware because RingRTC/WebRTC crashes while creating the call offer at PeerConnection.getLocalDescription / nativeGetLocalDescription."
                } else {
                    "Calls are disabled on this Xiaomi/POCO Android ${Build.VERSION.RELEASE} firmware because RingRTC/WebRTC crashes while creating the call offer at PeerConnection.getLocalDescription / nativeGetLocalDescription."
                },
                knownCrashRuntime = true,
                diagnosticsPassed = diagnosticsPassed,
            )
            diagnosticsPassed -> CallAudioCompatibility(
                status = "supported",
                reason = "Audio diagnostics passed on this device.",
                knownCrashRuntime = knownCrashRuntime,
                diagnosticsPassed = true,
            )
            experimentalOverride -> CallAudioCompatibility(
                status = "experimental",
                reason = "Experimental calls are enabled before audio diagnostics have passed.",
                knownCrashRuntime = knownCrashRuntime,
                diagnosticsPassed = false,
            )
            else -> CallAudioCompatibility(
                status = "experimental",
                reason = "Calls remain experimental until audio diagnostics pass on this device.",
                knownCrashRuntime = knownCrashRuntime,
                diagnosticsPassed = false,
            )
        }
    }

    suspend fun runLocalAudioDiagnostics(
        compatibility: CallAudioCompatibility,
    ): AudioDiagnosticsReport = withContext(Dispatchers.Default) {
        val steps = mutableListOf<AudioDiagnosticStep>()
        val microphoneGranted = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED
        steps += AudioDiagnosticStep(
            name = "Microphone permission",
            status = if (microphoneGranted) "passed" else "blocked",
            detail = if (microphoneGranted) "RECORD_AUDIO is granted." else "RECORD_AUDIO is not granted.",
        )

        if (microphoneGranted) {
            steps += runCatching { openMicrophone() }.fold(
                onSuccess = { AudioDiagnosticStep("Open microphone", "passed", it) },
                onFailure = { AudioDiagnosticStep("Open microphone", "failed", it.safeMessage()) },
            )
            steps += runCatching { recordTwoSeconds() }.fold(
                onSuccess = { AudioDiagnosticStep("Record 2 seconds", "passed", it) },
                onFailure = { AudioDiagnosticStep("Record 2 seconds", "failed", it.safeMessage()) },
            )
        } else {
            steps += AudioDiagnosticStep("Open microphone", "blocked", "Skipped until microphone permission is granted.")
            steps += AudioDiagnosticStep("Record 2 seconds", "blocked", "Skipped until microphone permission is granted.")
        }

        steps += runCatching { playTestTone() }.fold(
            onSuccess = { AudioDiagnosticStep("Play local test tone", "passed", it) },
            onFailure = { AudioDiagnosticStep("Play local test tone", "failed", it.safeMessage()) },
        )

        if (compatibility.knownCrashRuntime) {
            steps += blockedWebRtcDiagnosticOverview()
        }

        snapshot(
            compatibility = compatibility,
            steps = steps,
        )
    }

    fun snapshot(
        compatibility: CallAudioCompatibility,
        steps: List<AudioDiagnosticStep> = emptyList(),
    ): AudioDiagnosticsReport {
        val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val route = currentRoute(audioManager)
        val bluetooth = hasBluetoothRoute(audioManager)
        val speakerAvailable = audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
            .any { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
        val firmware = listOfNotNull(
            getSystemProperty("ro.miui.ui.version.name")?.takeIf { it.isNotBlank() }?.let { "MIUI $it" },
            getSystemProperty("ro.mi.os.version.name")?.takeIf { it.isNotBlank() }?.let { "HyperOS $it" },
            Build.DISPLAY.takeIf { it.isNotBlank() },
        ).joinToString(" / ").ifBlank { "Unknown" }
        val summary = when {
            compatibility.status == "disabled-known-ringrtc-crash" -> "Disabled: known RingRTC native offer crash"
            steps.any { it.status == "failed" } -> "Failed: audio stack needs compatibility work"
            steps.any { it.status == "blocked" } -> "Blocked: permission or native safety guard"
            steps.isNotEmpty() -> "Passed: local audio checks completed"
            else -> "Not run"
        }
        return AudioDiagnosticsReport(
            generatedAt = Instant.now().toString(),
            summary = summary,
            device = listOf(Build.MANUFACTURER, Build.BRAND, Build.MODEL, Build.DEVICE)
                .filter { it.isNotBlank() }
                .joinToString(" / "),
            androidVersion = "Android ${Build.VERSION.RELEASE} SDK ${Build.VERSION.SDK_INT}",
            firmware = firmware,
            currentRoute = route,
            bluetoothConnected = bluetooth,
            speakerphoneAvailable = speakerAvailable,
            compatibilityStatus = compatibility.status,
            compatibilityReason = compatibility.reason,
            steps = steps,
        )
    }

    @SuppressLint("MissingPermission")
    private fun openMicrophone(): String {
        val record = buildAudioRecord()
        try {
            if (record.state != AudioRecord.STATE_INITIALIZED) {
                error("AudioRecord did not initialize.")
            }
            return "AudioRecord initialized using VOICE_COMMUNICATION."
        } finally {
            record.release()
        }
    }

    @SuppressLint("MissingPermission")
    private fun recordTwoSeconds(): String {
        val record = buildAudioRecord()
        val buffer = ShortArray(max(1600, minRecordBufferSamples()))
        var total = 0
        try {
            if (record.state != AudioRecord.STATE_INITIALIZED) {
                error("AudioRecord did not initialize.")
            }
            record.startRecording()
            val deadline = System.nanoTime() + 2_000_000_000L
            while (System.nanoTime() < deadline) {
                val read = record.read(buffer, 0, buffer.size)
                if (read > 0) {
                    total += read
                }
            }
            if (total <= 0) {
                error("AudioRecord opened but returned no microphone samples.")
            }
            return "Captured $total PCM samples."
        } finally {
            runCatching { record.stop() }
            record.release()
        }
    }

    private suspend fun playTestTone(): String {
        val failures = mutableListOf<String>()
        for (profile in playbackProfiles()) {
            val result = runCatching { playToneWithProfile(profile) }
            if (result.isSuccess) {
                return result.getOrThrow()
            }
            failures += "${profile.label}: ${result.exceptionOrNull()?.safeMessage() ?: "failed"}"
        }
        val toneGeneratorResult = runCatching { playToneWithToneGenerator() }
        if (toneGeneratorResult.isSuccess) {
            return toneGeneratorResult.getOrThrow()
        }
        failures += "ToneGenerator notification tone: ${toneGeneratorResult.exceptionOrNull()?.safeMessage() ?: "failed"}"
        error(failures.joinToString("; "))
    }

    private suspend fun playToneWithProfile(profile: PlaybackProfile): String {
        val minBuffer = AudioTrack.getMinBufferSize(
            profile.sampleRate,
            profile.channelMask,
            AudioFormat.ENCODING_PCM_16BIT,
        )
        if (minBuffer <= 0) {
            error("AudioTrack min buffer unavailable ($minBuffer).")
        }
        val sampleCount = profile.sampleRate * 350 / 1_000
        val tone = buildToneSamples(
            sampleRate = profile.sampleRate,
            sampleCount = sampleCount,
            channels = profile.channels,
        )
        val bufferBytes = max(minBuffer, tone.size * Short.SIZE_BYTES)
        val track = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(profile.usage)
                    .setContentType(profile.contentType)
                    .build(),
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(profile.sampleRate)
                    .setChannelMask(profile.channelMask)
                    .build(),
            )
            .setBufferSizeInBytes(bufferBytes)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()
        try {
            if (track.state != AudioTrack.STATE_INITIALIZED) {
                error("AudioTrack did not initialize.")
            }
            profile.preferredDeviceType?.let { preferredType ->
                val preferredDevice = audioManager().getDevices(AudioManager.GET_DEVICES_OUTPUTS)
                    .firstOrNull { it.type == preferredType }
                if (preferredDevice != null && !track.setPreferredDevice(preferredDevice)) {
                    error("AudioTrack rejected preferred route ${deviceTypeLabel(preferredType)}.")
                }
            }
            track.play()
            val written = track.write(tone, 0, tone.size)
            if (written <= 0) {
                error("AudioTrack write failed ($written).")
            }
            delay(360L)
            return "Played local tone with ${profile.label}."
        } finally {
            runCatching { track.pause() }
            runCatching { track.flush() }
            track.release()
        }
    }

    private fun buildToneSamples(
        sampleRate: Int,
        sampleCount: Int,
        channels: Int,
    ): ShortArray {
        val tone = ShortArray(sampleCount * channels)
        for (index in 0 until sampleCount) {
            val sample = (sin(2.0 * PI * 440.0 * index / sampleRate) * Short.MAX_VALUE * 0.12).toInt().toShort()
            repeat(channels) { channel ->
                tone[index * channels + channel] = sample
            }
        }
        return tone
    }

    private suspend fun playToneWithToneGenerator(): String {
        val toneGenerator = ToneGenerator(AudioManager.STREAM_NOTIFICATION, 70)
        try {
            val started = toneGenerator.startTone(ToneGenerator.TONE_PROP_BEEP, 350)
            if (!started) {
                error("ToneGenerator rejected the test tone.")
            }
            delay(380L)
            return "Played local tone with Android ToneGenerator notification fallback."
        } finally {
            runCatching { toneGenerator.stopTone() }
            toneGenerator.release()
        }
    }

    @SuppressLint("MissingPermission")
    private fun buildAudioRecord(): AudioRecord {
        val sampleRate = 16_000
        val bufferBytes = max(
            AudioRecord.getMinBufferSize(
                sampleRate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ),
            sampleRate * Short.SIZE_BYTES,
        )
        return AudioRecord.Builder()
            .setAudioSource(MediaRecorder.AudioSource.VOICE_COMMUNICATION)
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(sampleRate)
                    .setChannelMask(AudioFormat.CHANNEL_IN_MONO)
                    .build(),
            )
            .setBufferSizeInBytes(bufferBytes)
            .build()
    }

    private fun minRecordBufferSamples(): Int {
        val minBytes = AudioRecord.getMinBufferSize(
            16_000,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        )
        return max(800, minBytes / Short.SIZE_BYTES)
    }

    private fun currentRoute(audioManager: AudioManager): String =
        audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
            .firstOrNull { it.type in activeOutputTypes }
            ?.let { deviceTypeLabel(it.type) }
            ?: "Unknown"

    private fun hasBluetoothRoute(audioManager: AudioManager): Boolean =
        audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS).any {
            it.type == AudioDeviceInfo.TYPE_BLUETOOTH_A2DP || it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO
        }

    private fun deviceTypeLabel(type: Int): String = when (type) {
        AudioDeviceInfo.TYPE_BUILTIN_EARPIECE -> "Earpiece"
        AudioDeviceInfo.TYPE_BUILTIN_SPEAKER -> "Speaker"
        AudioDeviceInfo.TYPE_BLUETOOTH_A2DP -> "Bluetooth A2DP"
        AudioDeviceInfo.TYPE_BLUETOOTH_SCO -> "Bluetooth SCO"
        AudioDeviceInfo.TYPE_WIRED_HEADPHONES -> "Wired headphones"
        AudioDeviceInfo.TYPE_WIRED_HEADSET -> "Wired headset"
        AudioDeviceInfo.TYPE_USB_HEADSET -> "USB headset"
        else -> "Audio device $type"
    }

    private fun Throwable.safeMessage(): String =
        message?.takeIf { it.isNotBlank() } ?: javaClass.simpleName

    private fun getSystemProperty(key: String): String? = runCatching {
        val clazz = Class.forName("android.os.SystemProperties")
        val method = clazz.getMethod("get", String::class.java)
        method.invoke(null, key) as? String
    }.getOrNull()

    companion object {
        fun blockedWebRtcDiagnosticOverview(): AudioDiagnosticStep =
            AudioDiagnosticStep(
                name = "RingRTC/WebRTC native diagnostics",
                status = "blocked",
                detail = "Skipped because this firmware is known to crash inside RingRTC/WebRTC while creating an offer at PeerConnection.getLocalDescription / nativeGetLocalDescription.",
            )

        fun blockedWebRtcDiagnosticSteps(): List<AudioDiagnosticStep> =
            listOf(
                AudioDiagnosticStep(
                    name = "RingRTC runtime",
                    status = "blocked",
                    detail = "Skipped because this Xiaomi/POCO Android 16 profile has a native RingRTC/WebRTC crash and native crashes cannot be caught safely.",
                ),
                AudioDiagnosticStep(
                    name = "RingRTC outgoing offer",
                    status = "blocked",
                    detail = "Skipped to avoid the known crash at PeerConnection.getLocalDescription / nativeGetLocalDescription.",
                ),
                AudioDiagnosticStep(
                    name = "RingRTC local audio track",
                    status = "blocked",
                    detail = "Skipped because RingRTC audio setup is not safe on this firmware until an upstream/device-specific workaround exists.",
                ),
            )

        private val activeOutputTypes = setOf(
            AudioDeviceInfo.TYPE_BUILTIN_EARPIECE,
            AudioDeviceInfo.TYPE_BUILTIN_SPEAKER,
            AudioDeviceInfo.TYPE_BLUETOOTH_A2DP,
            AudioDeviceInfo.TYPE_BLUETOOTH_SCO,
            AudioDeviceInfo.TYPE_WIRED_HEADPHONES,
            AudioDeviceInfo.TYPE_WIRED_HEADSET,
            AudioDeviceInfo.TYPE_USB_HEADSET,
        )

        fun isKnownXiaomiWebRtcCrashRuntime(): Boolean {
            val release = Build.VERSION.RELEASE.orEmpty()
            val fingerprint = Build.FINGERPRINT.orEmpty().lowercase()
            val hardware = listOf(
                Build.BRAND,
                Build.DEVICE,
                Build.MANUFACTURER,
                Build.MODEL,
                Build.PRODUCT,
            ).joinToString(" ").lowercase()
            val xiaomiFamily = listOf("poco", "xiaomi", "redmi", "annibale").any { token ->
                token in hardware || token in fingerprint
            }
            val android16OrNewer = Build.VERSION.SDK_INT >= 36 || release.startsWith("16")
            return android16OrNewer && xiaomiFamily
        }
    }

    private fun audioManager(): AudioManager =
        appContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager

    private fun playbackProfiles(): List<PlaybackProfile> {
        val speaker = AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
        return listOf(
            PlaybackProfile(
                label = "media stream, 48 kHz stereo",
                usage = AudioAttributes.USAGE_MEDIA,
                contentType = AudioAttributes.CONTENT_TYPE_MUSIC,
                sampleRate = 48_000,
                channelMask = AudioFormat.CHANNEL_OUT_STEREO,
                channels = 2,
                preferredDeviceType = null,
            ),
            PlaybackProfile(
                label = "media stream, 44.1 kHz stereo",
                usage = AudioAttributes.USAGE_MEDIA,
                contentType = AudioAttributes.CONTENT_TYPE_MUSIC,
                sampleRate = 44_100,
                channelMask = AudioFormat.CHANNEL_OUT_STEREO,
                channels = 2,
                preferredDeviceType = null,
            ),
            PlaybackProfile(
                label = "voice stream, 48 kHz mono",
                usage = AudioAttributes.USAGE_VOICE_COMMUNICATION,
                contentType = AudioAttributes.CONTENT_TYPE_SPEECH,
                sampleRate = 48_000,
                channelMask = AudioFormat.CHANNEL_OUT_MONO,
                channels = 1,
                preferredDeviceType = null,
            ),
            PlaybackProfile(
                label = "speaker media stream, 48 kHz stereo",
                usage = AudioAttributes.USAGE_MEDIA,
                contentType = AudioAttributes.CONTENT_TYPE_MUSIC,
                sampleRate = 48_000,
                channelMask = AudioFormat.CHANNEL_OUT_STEREO,
                channels = 2,
                preferredDeviceType = speaker,
            ),
            PlaybackProfile(
                label = "speaker voice stream, 16 kHz mono",
                usage = AudioAttributes.USAGE_VOICE_COMMUNICATION,
                contentType = AudioAttributes.CONTENT_TYPE_SPEECH,
                sampleRate = 16_000,
                channelMask = AudioFormat.CHANNEL_OUT_MONO,
                channels = 1,
                preferredDeviceType = speaker,
            ),
        )
    }
}

private data class PlaybackProfile(
    val label: String,
    val usage: Int,
    val contentType: Int,
    val sampleRate: Int,
    val channelMask: Int,
    val channels: Int,
    val preferredDeviceType: Int?,
)
