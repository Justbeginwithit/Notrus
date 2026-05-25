package com.notrus.android.ui

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.util.Base64
import android.util.Log as AndroidLog
import androidx.core.content.ContextCompat
import com.notrus.android.model.AudioDiagnosticStep
import com.notrus.android.model.RelayIceServerConfig
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.signal.ringrtc.AudioConfig
import org.signal.ringrtc.CallException
import org.signal.ringrtc.CallId
import org.signal.ringrtc.CallManager
import org.signal.ringrtc.CallSummary
import org.signal.ringrtc.CameraControl
import org.signal.ringrtc.Log
import org.signal.ringrtc.NetworkRoute
import org.signal.ringrtc.Remote
import org.webrtc.CapturerObserver
import org.webrtc.EglBase
import org.webrtc.PeerConnection
import org.webrtc.VideoFrame
import org.webrtc.VideoSink

data class NotrusCallIceCandidate(
    val sdpMid: String?,
    val sdpMLineIndex: Int,
    val sdp: String,
)

data class NotrusCallMediaDescription(
    val type: String,
    val sdp: String,
    val iceCandidates: List<NotrusCallIceCandidate>,
    val iceCandidatePolicy: String,
    val ringRtcCallId: Long? = null,
    val ringRtcPayload: String? = null,
    val ringRtcIceCandidates: List<String> = emptyList(),
    val ringRtcRemoteDeviceId: Int = RINGRTC_LOCAL_DEVICE_ID,
)

data class NotrusCallRuntimeEvent(
    val kind: String,
    val detail: String,
    val callId: String? = null,
)

class NotrusCallMediaEngine(
    context: Context,
    runtimeEventHandler: (NotrusCallRuntimeEvent) -> Unit = {},
) {
    private val appContext = context.applicationContext
    private val controller = RingRtcCallController(appContext, runtimeEventHandler)
    @Volatile private var muted = false

    fun startLocalAudio(muted: Boolean): String {
        ensureMicrophonePermission()
        this.muted = muted
        controller.ensureReady()
        controller.setMuted(muted)
        return "Signal RingRTC call engine is ready; Android microphone capture starts inside RingRTC."
    }

    suspend fun createOffer(
        callId: String,
        iceConfig: RelayIceServerConfig?,
        localUserId: String,
        remoteUserId: String,
    ): NotrusCallMediaDescription = withContext(Dispatchers.Default) {
        ensureMicrophonePermission()
        controller.createOffer(
            outerCallId = callId,
            localUserId = localUserId,
            remoteUserId = remoteUserId,
            iceConfig = iceConfig,
            muted = muted,
        )
    }

    suspend fun createAnswer(
        callId: String,
        iceConfig: RelayIceServerConfig?,
        localUserId: String,
        remoteUserId: String,
        remoteOffer: NotrusCallMediaDescription,
    ): NotrusCallMediaDescription = withContext(Dispatchers.Default) {
        ensureMicrophonePermission()
        controller.createAnswer(
            outerCallId = callId,
            localUserId = localUserId,
            remoteUserId = remoteUserId,
            iceConfig = iceConfig,
            remoteOffer = remoteOffer,
            muted = muted,
        )
    }

    suspend fun applyRemoteDescription(
        description: NotrusCallMediaDescription,
        localUserId: String,
        remoteUserId: String,
    ) = withContext(Dispatchers.Default) {
        controller.applyRemoteSignal(
            description = description,
            localUserId = localUserId,
            remoteUserId = remoteUserId,
        )
    }

    fun drainPendingIceCandidates(): List<NotrusCallMediaDescription> =
        controller.drainPendingSignals()

    fun markCurrentSignalSent() {
        controller.markCurrentSignalSent()
    }

    fun markCurrentSignalFailed() {
        controller.markCurrentSignalFailed()
    }

    fun setMuted(muted: Boolean) {
        this.muted = muted
        controller.setMuted(muted)
    }

    fun stopLocalAudio() {
        controller.disposeCall()
    }

    fun release() {
        stopLocalAudio()
        controller.close()
    }

    suspend fun runNativeDiagnostics(allowKnownCrashRisk: Boolean): List<AudioDiagnosticStep> =
        withContext(Dispatchers.Default) {
            if (AndroidAudioDiagnostics.isKnownXiaomiWebRtcCrashRuntime()) {
                val unsafeNote = if (allowKnownCrashRisk) {
                    " Unsafe diagnostics were requested, but this native crash path is fatal and remains blocked."
                } else {
                    ""
                }
                return@withContext AndroidAudioDiagnostics.blockedWebRtcDiagnosticSteps().map { step ->
                    if (step.name == "RingRTC outgoing offer") {
                        step.copy(detail = step.detail + unsafeNote)
                    } else {
                        step
                    }
                }
            }
            val steps = mutableListOf<AudioDiagnosticStep>()
            steps += runCatching {
                controller.ensureReady()
                "Signal RingRTC runtime initialized without manually creating a WebRTC peer connection."
            }.fold(
                onSuccess = { AudioDiagnosticStep("Signal RingRTC runtime", "passed", it) },
                onFailure = { AudioDiagnosticStep("Signal RingRTC runtime", "failed", it.safeMessage()) },
            )
            steps += runCatching {
                controller.createAndCloseManagerForDiagnostics()
                "RingRTC CallManager can be created and disposed safely."
            }.fold(
                onSuccess = { AudioDiagnosticStep("RingRTC call manager", "passed", it) },
                onFailure = { AudioDiagnosticStep("RingRTC call manager", "failed", it.safeMessage()) },
            )
            if (allowKnownCrashRisk) {
                steps += AudioDiagnosticStep(
                    "RingRTC outgoing call object",
                    "blocked",
                    "Skipped in automated diagnostics to avoid opening live microphone capture without a call notification.",
                )
            }
            steps
        }

    private fun ensureMicrophonePermission() {
        if (ContextCompat.checkSelfPermission(appContext, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            throw SecurityException("Microphone permission is required before starting a voice call.")
        }
    }

}

private fun Throwable.safeMessage(): String =
    message?.takeIf { it.isNotBlank() } ?: javaClass.simpleName

private class RingRtcCallController(
    private val context: Context,
    private val runtimeEventHandler: (NotrusCallRuntimeEvent) -> Unit,
) : CallManager.Observer {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var manager: CallManager? = null
    private var currentExchange: RingRtcExchange? = null
    private var currentIceServers: List<PeerConnection.IceServer> = emptyList()
    private var currentHideIp: Boolean = false
    private var localUserId: String? = null
    private var eglBase: EglBase? = null
    @Volatile private var audioControlReady = false
    @Volatile private var desiredAudioEnabled = true
    @Volatile private var lastAppliedAudioEnabled: Boolean? = null
    @Volatile private var lastAudioLevelStatusAt = 0L
    private var audioEnableRetryJob: Job? = null

    fun ensureReady() {
        ensureRingRtcInitialized(context)
        ensureManager(null)
    }

    fun createAndCloseManagerForDiagnostics() {
        ensureRingRtcInitialized(context)
        val diagnosticManager = CallManager.createCallManager(NoOpRingRtcObserver())
            ?: error("RingRTC CallManager returned null.")
        diagnosticManager.close()
    }

    suspend fun createOffer(
        outerCallId: String,
        localUserId: String,
        remoteUserId: String,
        iceConfig: RelayIceServerConfig?,
        muted: Boolean,
    ): NotrusCallMediaDescription {
        val callManager = ensureManager(localUserId)
        audioEnableRetryJob?.cancel()
        audioEnableRetryJob = null
        audioControlReady = false
        lastAppliedAudioEnabled = null
        setMuted(muted)
        val exchange = RingRtcExchange(outerCallId = outerCallId, remoteUserId = remoteUserId)
        currentExchange = exchange
        currentIceServers = iceServers(iceConfig)
        currentHideIp = forceTurnOnly(iceConfig)
        callManager.call(
            NotrusRingRtcRemote(remoteUserId),
            CallManager.CallMediaType.AUDIO_CALL,
            RINGRTC_LOCAL_DEVICE_ID,
        )
        val offer = exchange.awaitOffer()
        val candidates = exchange.awaitIceCandidates()
        return ringRtcMediaDescription(
            type = "offer",
            ringRtcCallId = offer.callId ?: exchange.ringRtcCallId ?: error("RingRTC did not assign a call id."),
            payload = offer.payload,
            candidates = candidates,
            remoteDeviceId = offer.remoteDeviceId,
            forceTurnOnly = forceTurnOnly(iceConfig),
        )
    }

    suspend fun createAnswer(
        outerCallId: String,
        localUserId: String,
        remoteUserId: String,
        iceConfig: RelayIceServerConfig?,
        remoteOffer: NotrusCallMediaDescription,
        muted: Boolean,
    ): NotrusCallMediaDescription {
        val callManager = ensureManager(localUserId)
        audioEnableRetryJob?.cancel()
        audioEnableRetryJob = null
        audioControlReady = false
        lastAppliedAudioEnabled = null
        setMuted(muted)
        val ringRtcCallId = CallId(remoteOffer.ringRtcCallId ?: error("The incoming RingRTC offer is missing its call id."))
        val remote = NotrusRingRtcRemote(remoteUserId)
        val exchange = RingRtcExchange(
            outerCallId = outerCallId,
            remoteUserId = remoteUserId,
            ringRtcCallId = ringRtcCallId,
        )
        currentExchange = exchange
        currentIceServers = iceServers(iceConfig)
        currentHideIp = forceTurnOnly(iceConfig)
        callManager.receivedOffer(
            ringRtcCallId,
            remote,
            remoteOffer.ringRtcRemoteDeviceId,
            remoteOffer.requireRingRtcPayloadBytes("offer"),
            0L,
            CallManager.CallMediaType.AUDIO_CALL,
            RINGRTC_LOCAL_DEVICE_ID,
            ringRtcIdentityBytes(remoteUserId),
            ringRtcIdentityBytes(localUserId),
        )
        if (remoteOffer.ringRtcIceCandidates.isNotEmpty()) {
            callManager.receivedIceCandidates(
                ringRtcCallId,
                remote,
                remoteOffer.ringRtcRemoteDeviceId,
                remoteOffer.ringRtcIceCandidateBytes(),
            )
        }
        callManager.acceptCall(ringRtcCallId)
        retryApplyDesiredAudioEnabled("after acceptCall")
        val answer = exchange.awaitAnswer()
        val candidates = exchange.awaitIceCandidates()
        return ringRtcMediaDescription(
            type = "answer",
            ringRtcCallId = answer.callId ?: ringRtcCallId,
            payload = answer.payload,
            candidates = candidates,
            remoteDeviceId = answer.remoteDeviceId,
            forceTurnOnly = forceTurnOnly(iceConfig),
        )
    }

    fun applyRemoteSignal(
        description: NotrusCallMediaDescription,
        localUserId: String,
        remoteUserId: String,
    ) {
        val callManager = ensureManager(localUserId)
        val remote = NotrusRingRtcRemote(remoteUserId)
        when (description.type.lowercase()) {
            "answer" -> {
                val ringRtcCallId = CallId(description.ringRtcCallId ?: return)
                callManager.receivedAnswer(
                    ringRtcCallId,
                    remote,
                    description.ringRtcRemoteDeviceId,
                    description.requireRingRtcPayloadBytes("answer"),
                    ringRtcIdentityBytes(remoteUserId),
                    ringRtcIdentityBytes(localUserId),
                )
                if (description.ringRtcIceCandidates.isNotEmpty()) {
                    callManager.receivedIceCandidates(
                        ringRtcCallId,
                        remote,
                        description.ringRtcRemoteDeviceId,
                        description.ringRtcIceCandidateBytes(),
                    )
                }
                retryApplyDesiredAudioEnabled("after remote answer")
            }
            "ice-candidate", "candidate" -> {
                val ringRtcCallId = CallId(description.ringRtcCallId ?: return)
                callManager.receivedIceCandidates(
                    ringRtcCallId,
                    remote,
                    description.ringRtcRemoteDeviceId,
                    description.ringRtcIceCandidateBytes(),
                )
                retryApplyDesiredAudioEnabled("after remote ice")
            }
            "opaque", "call-message" -> {
                callManager.receivedCallMessage(
                    ringRtcUuid(remoteUserId),
                    description.ringRtcRemoteDeviceId,
                    RINGRTC_LOCAL_DEVICE_ID,
                    description.requireRingRtcPayloadBytes("opaque call message"),
                    0L,
                )
            }
        }
    }

    fun setMuted(muted: Boolean) {
        desiredAudioEnabled = !muted
        if (audioControlReady) {
            retryApplyDesiredAudioEnabled("mute changed")
        }
    }

    fun drainPendingSignals(): List<NotrusCallMediaDescription> =
        currentExchange
            ?.drainPendingSignalBatches()
            ?.map { batch ->
                ringRtcIceCandidateDescription(
                    ringRtcCallId = batch.callId,
                    candidates = batch.candidates,
                    remoteDeviceId = batch.remoteDeviceId,
                    forceTurnOnly = currentHideIp,
                )
            }
            .orEmpty()
            .plus(
                currentExchange
                    ?.drainPendingOpaqueMessages()
                    ?.map { message ->
                        ringRtcOpaqueMessageDescription(
                            payload = message.payload,
                            remoteDeviceId = message.remoteDeviceId,
                            forceTurnOnly = currentHideIp,
                        )
                    }
                    .orEmpty(),
            )

    fun markCurrentSignalSent() {
        currentExchange?.ringRtcCallId?.let { callId ->
            runCatching { manager?.messageSent(callId) }
        }
    }

    fun markCurrentSignalFailed() {
        currentExchange?.ringRtcCallId?.let { callId ->
            runCatching { manager?.messageSendFailure(callId) }
        }
    }

    fun disposeCall() {
        audioEnableRetryJob?.cancel()
        audioEnableRetryJob = null
        runCatching { manager?.hangup() }
        runCatching { manager?.reset() }
        currentExchange = null
        currentIceServers = emptyList()
        currentHideIp = false
        audioControlReady = false
        lastAppliedAudioEnabled = null
    }

    fun close() {
        disposeCall()
        scope.cancel()
        runCatching { manager?.close() }
        manager = null
        runCatching { eglBase?.release() }
        eglBase = null
    }

    override fun onStartCall(
        remote: Remote,
        callId: CallId,
        isOutgoing: Boolean,
        callMediaType: CallManager.CallMediaType,
    ) {
        val exchange = currentExchange ?: run {
            runCatching { manager?.drop(callId) }
            return
        }
        exchange.ringRtcCallId = callId
        val callManager = manager ?: return
        runCatching {
            callManager.proceed(
                callId,
                context,
                ringRtcEglBase(),
                defensiveAudioConfig(),
                NoOpVideoSink,
                NoOpVideoSink,
                NoOpCameraControl,
                currentIceServers,
                currentHideIp,
                CallManager.DataMode.NORMAL,
                RINGRTC_AUDIO_LEVEL_INTERVAL_MS,
                RINGRTC_DRED_DURATION_SECONDS,
                false,
                false,
            )
            audioControlReady = true
            emit("ringrtc-proceed", "RingRTC media setup started.")
            retryApplyDesiredAudioEnabled("after proceed")
        }.onFailure { error ->
            emit("ringrtc-failed", "RingRTC media setup failed: ${error.safeMessage()}")
            exchange.fail(error)
        }
    }

    override fun onCallEnded(remote: Remote, reason: CallManager.CallEndReason, callSummary: CallSummary) {
        val exchange = currentExchange ?: return
        exchange.status = "RingRTC ended the call: $reason"
        emit("ringrtc-ended", "RingRTC ended the media call: $reason")
    }

    override fun onCallEvent(remote: Remote, event: CallManager.CallEvent) {
        val exchange = currentExchange ?: return
        exchange.status = "RingRTC call event: $event"
        when (event) {
            CallManager.CallEvent.LOCAL_CONNECTED,
            CallManager.CallEvent.REMOTE_CONNECTED,
            CallManager.CallEvent.RECONNECTED -> {
                emit("ringrtc-media-connected", "RingRTC media is connected.")
                retryApplyDesiredAudioEnabled("after $event")
            }
            CallManager.CallEvent.RECONNECTING -> {
                emit("ringrtc-reconnecting", "RingRTC media is reconnecting.")
            }
            CallManager.CallEvent.LOCAL_RINGING,
            CallManager.CallEvent.REMOTE_RINGING -> {
                emit("ringrtc-ringing", "RingRTC reported ringing.")
            }
            CallManager.CallEvent.REMOTE_AUDIO_ENABLE -> {
                emit("ringrtc-remote-audio", "Remote microphone is enabled.")
            }
            CallManager.CallEvent.REMOTE_AUDIO_DISABLE -> {
                emit("ringrtc-remote-audio", "Remote microphone is muted.")
            }
            CallManager.CallEvent.GLARE_HANDLING_FAILURE,
            CallManager.CallEvent.RECEIVED_OFFER_EXPIRED,
            CallManager.CallEvent.RECEIVED_OFFER_WHILE_ACTIVE,
            CallManager.CallEvent.RECEIVED_OFFER_WITH_GLARE -> {
                emit("ringrtc-failed", "RingRTC rejected the competing call state: $event")
            }
            else -> {
                emit("ringrtc-event", "RingRTC event: $event")
            }
        }
    }

    override fun onNetworkRouteChanged(remote: Remote, networkRoute: NetworkRoute) {
        val exchange = currentExchange ?: return
        exchange.status = "RingRTC route changed: ${networkRoute.localAdapterType}"
        emit("ringrtc-route", "RingRTC route changed: ${networkRoute.localAdapterType}")
    }

    override fun onAudioLevels(remote: Remote, capturedLevel: Int, receivedLevel: Int) {
        currentExchange ?: return
        val now = System.currentTimeMillis()
        if ((capturedLevel > 0 || receivedLevel > 0) && now - lastAudioLevelStatusAt > 1500L) {
            lastAudioLevelStatusAt = now
            emit(
                "ringrtc-audio-levels",
                "RingRTC audio levels: local=$capturedLevel remote=$receivedLevel",
            )
        }
    }
    override fun onLowBandwidthForVideo(remote: Remote, lowBandwidth: Boolean) = Unit
    override fun onCallConcluded(remote: Remote) = Unit

    override fun onSendOffer(
        callId: CallId,
        remote: Remote,
        remoteDevice: Int?,
        broadcast: Boolean,
        opaque: ByteArray,
        callMediaType: CallManager.CallMediaType,
    ) {
        currentExchange?.completeOffer(RingRtcLocalPayload(callId, opaque, remoteDevice ?: RINGRTC_LOCAL_DEVICE_ID))
    }

    override fun onSendAnswer(
        callId: CallId,
        remote: Remote,
        remoteDevice: Int?,
        broadcast: Boolean,
        opaque: ByteArray,
    ) {
        currentExchange?.completeAnswer(RingRtcLocalPayload(callId, opaque, remoteDevice ?: RINGRTC_LOCAL_DEVICE_ID))
    }

    override fun onSendIceCandidates(
        callId: CallId,
        remote: Remote,
        remoteDevice: Int?,
        broadcast: Boolean,
        opaqueCandidates: MutableList<ByteArray>,
    ) {
        currentExchange?.addIceCandidates(
            RingRtcCandidateBatch(
                callId = callId,
                candidates = opaqueCandidates,
                remoteDeviceId = remoteDevice ?: RINGRTC_LOCAL_DEVICE_ID,
            ),
        )
    }

    override fun onSendHangup(
        callId: CallId,
        remote: Remote,
        remoteDevice: Int?,
        broadcast: Boolean,
        hangupType: CallManager.HangupType,
        deviceId: Int?,
    ) {
        currentExchange?.status = "RingRTC requested hangup: $hangupType"
    }

    override fun onSendBusy(callId: CallId, remote: Remote, remoteDevice: Int?, broadcast: Boolean) {
        currentExchange?.status = "RingRTC reported busy."
    }

    override fun onSendCallMessage(recipientUuid: UUID, message: ByteArray, urgency: CallManager.CallMessageUrgency) {
        currentExchange?.addOpaqueMessage(
            RingRtcOpaqueMessage(
                payload = message,
                remoteDeviceId = RINGRTC_LOCAL_DEVICE_ID,
            ),
        )
    }
    override fun onSendCallMessageToGroup(groupId: ByteArray, message: ByteArray, urgency: CallManager.CallMessageUrgency, recipientUuids: MutableList<UUID>) = Unit
    override fun onSendCallMessageToAdhocGroup(
        message: ByteArray,
        urgency: CallManager.CallMessageUrgency,
        sendEndorsementsExpiration: Instant,
        ciphertextsByUuid: MutableMap<UUID, ByteArray>,
    ) = Unit
    override fun onSendHttpRequest(requestId: Long, url: String, method: CallManager.HttpMethod, headers: MutableList<org.signal.ringrtc.HttpHeader>?, body: ByteArray?) = Unit
    override fun onGroupCallRingUpdate(groupId: ByteArray, ringId: Long, sender: UUID, ringUpdate: CallManager.RingUpdate) = Unit

    private fun ensureManager(userId: String?): CallManager {
        ensureRingRtcInitialized(context)
        val nextUserId = userId ?: localUserId
        if (manager == null) {
            manager = CallManager.createCallManager(this)
                ?: error("RingRTC CallManager returned null.")
        }
        if (nextUserId != null && nextUserId != localUserId) {
            manager?.setSelfUuid(ringRtcUuid(nextUserId))
            localUserId = nextUserId
        }
        return manager ?: error("RingRTC CallManager is unavailable.")
    }

    private fun retryApplyDesiredAudioEnabled(stage: String) {
        if (!audioControlReady) {
            return
        }
        val exchange = currentExchange ?: return
        audioEnableRetryJob?.cancel()
        audioEnableRetryJob = scope.launch {
            repeat(RINGRTC_AUDIO_ENABLE_RETRY_COUNT) { attempt ->
                if (currentExchange !== exchange || !audioControlReady) {
                    return@launch
                }
                if (applyDesiredAudioEnabled("$stage${if (attempt == 0) "" else " retry $attempt"}")) {
                    return@launch
                }
                delay(RINGRTC_AUDIO_ENABLE_RETRY_DELAY_MS)
            }
        }
    }

    private fun applyDesiredAudioEnabled(stage: String): Boolean {
        if (!audioControlReady) {
            return false
        }
        currentExchange ?: return false
        val callManager = manager ?: return false
        if (lastAppliedAudioEnabled == desiredAudioEnabled) {
            return true
        }
        return runCatching {
            callManager.setAudioEnable(desiredAudioEnabled)
        }.fold(
            onSuccess = {
                lastAppliedAudioEnabled = desiredAudioEnabled
                emit(
                    "ringrtc-local-audio",
                    if (desiredAudioEnabled) {
                        "Android microphone is enabled in RingRTC ($stage)."
                    } else {
                        "Android microphone is muted in RingRTC ($stage)."
                    },
                )
                true
            },
            onFailure = { error ->
                emit(
                    "ringrtc-local-audio-pending",
                    "RingRTC microphone is not ready yet ($stage): ${error.safeMessage()}",
                )
                false
            },
        )
    }

    private fun emit(kind: String, detail: String) {
        AndroidLog.i("NotrusCallMedia", "$kind: $detail")
        runtimeEventHandler(
            NotrusCallRuntimeEvent(
                kind = kind,
                detail = detail,
                callId = currentExchange?.outerCallId,
            ),
        )
    }

    private fun ringRtcEglBase(): EglBase =
        eglBase ?: EglBase.create().also { eglBase = it }

    private fun iceServers(iceConfig: RelayIceServerConfig?): List<PeerConnection.IceServer> =
        iceConfig?.iceServers.orEmpty()
            .filter { it.urls.isNotEmpty() }
            .map { server ->
                PeerConnection.IceServer.builder(server.urls)
                    .setUsername(server.username.orEmpty())
                    .setPassword(server.credential.orEmpty())
                    .createIceServer()
            }

    private fun forceTurnOnly(iceConfig: RelayIceServerConfig?): Boolean =
        iceConfig?.routingMode.equals("turn-only", ignoreCase = true)
}

private data class RingRtcLocalPayload(
    val callId: CallId?,
    val payload: ByteArray,
    val remoteDeviceId: Int,
)

private data class RingRtcCandidateBatch(
    val callId: CallId,
    val candidates: List<ByteArray>,
    val remoteDeviceId: Int,
)

private data class RingRtcOpaqueMessage(
    val payload: ByteArray,
    val remoteDeviceId: Int,
)

private class RingRtcExchange(
    val outerCallId: String,
    val remoteUserId: String,
    @Volatile var ringRtcCallId: CallId? = null,
) {
    private val offer = CompletableDeferred<RingRtcLocalPayload>()
    private val answer = CompletableDeferred<RingRtcLocalPayload>()
    private val iceCandidates = mutableListOf<ByteArray>()
    private val pendingIceCandidateBatches = mutableListOf<RingRtcCandidateBatch>()
    private val pendingOpaqueMessages = mutableListOf<RingRtcOpaqueMessage>()
    @Volatile var status: String = "RingRTC call is starting."

    fun completeOffer(payload: RingRtcLocalPayload) {
        ringRtcCallId = payload.callId ?: ringRtcCallId
        if (!offer.isCompleted) {
            offer.complete(payload)
        }
    }

    fun completeAnswer(payload: RingRtcLocalPayload) {
        ringRtcCallId = payload.callId ?: ringRtcCallId
        if (!answer.isCompleted) {
            answer.complete(payload)
        }
    }

    @Synchronized
    fun addIceCandidates(batch: RingRtcCandidateBatch) {
        iceCandidates += batch.candidates
        pendingIceCandidateBatches += batch
    }

    @Synchronized
    fun addOpaqueMessage(message: RingRtcOpaqueMessage) {
        pendingOpaqueMessages += message
    }

    fun fail(error: Throwable) {
        if (!offer.isCompleted) {
            offer.completeExceptionally(error)
        }
        if (!answer.isCompleted) {
            answer.completeExceptionally(error)
        }
    }

    suspend fun awaitOffer(): RingRtcLocalPayload =
        withTimeout(RINGRTC_SIGNAL_TIMEOUT_MS) { offer.await() }

    suspend fun awaitAnswer(): RingRtcLocalPayload =
        withTimeout(RINGRTC_SIGNAL_TIMEOUT_MS) { answer.await() }

    suspend fun awaitIceCandidates(): List<ByteArray> {
        withTimeoutOrNull(RINGRTC_ICE_COLLECT_MS) {
            var lastCount = -1
            while (lastCount != snapshotIceCandidates().size) {
                lastCount = snapshotIceCandidates().size
                delay(220L)
            }
        }
        return snapshotIceCandidates()
    }

    @Synchronized
    private fun snapshotIceCandidates(): List<ByteArray> = iceCandidates.toList()

    @Synchronized
    fun drainPendingSignalBatches(): List<RingRtcCandidateBatch> =
        pendingIceCandidateBatches.toList().also { pendingIceCandidateBatches.clear() }

    @Synchronized
    fun drainPendingOpaqueMessages(): List<RingRtcOpaqueMessage> =
        pendingOpaqueMessages.toList().also { pendingOpaqueMessages.clear() }
}

private data class NotrusRingRtcRemote(
    val userId: String,
) : Remote {
    override fun recipientEquals(other: Remote?): Boolean =
        other is NotrusRingRtcRemote && other.userId == userId

    override fun toString(): String = "NotrusRingRtcRemote(${userId.take(8)})"
}

private object NoOpCameraControl : CameraControl {
    override fun hasCapturer(): Boolean = false
    override fun initCapturer(capturerObserver: CapturerObserver) = Unit
    override fun setEnabled(enabled: Boolean) = Unit
    override fun flip() = Unit
    override fun setOrientation(rotation: Int?) = Unit
}

private object NoOpVideoSink : VideoSink {
    override fun onFrame(frame: VideoFrame) = Unit
}

private class NoOpRingRtcObserver : CallManager.Observer {
    override fun onStartCall(remote: Remote, callId: CallId, isOutgoing: Boolean, callMediaType: CallManager.CallMediaType) = Unit
    override fun onCallEnded(remote: Remote, reason: CallManager.CallEndReason, callSummary: CallSummary) = Unit
    override fun onCallEvent(remote: Remote, event: CallManager.CallEvent) = Unit
    override fun onNetworkRouteChanged(remote: Remote, networkRoute: NetworkRoute) = Unit
    override fun onAudioLevels(remote: Remote, capturedLevel: Int, receivedLevel: Int) = Unit
    override fun onLowBandwidthForVideo(remote: Remote, lowBandwidth: Boolean) = Unit
    override fun onCallConcluded(remote: Remote) = Unit
    override fun onSendOffer(callId: CallId, remote: Remote, remoteDevice: Int?, broadcast: Boolean, opaque: ByteArray, callMediaType: CallManager.CallMediaType) = Unit
    override fun onSendAnswer(callId: CallId, remote: Remote, remoteDevice: Int?, broadcast: Boolean, opaque: ByteArray) = Unit
    override fun onSendIceCandidates(callId: CallId, remote: Remote, remoteDevice: Int?, broadcast: Boolean, opaqueCandidates: MutableList<ByteArray>) = Unit
    override fun onSendHangup(callId: CallId, remote: Remote, remoteDevice: Int?, broadcast: Boolean, hangupType: CallManager.HangupType, deviceId: Int?) = Unit
    override fun onSendBusy(callId: CallId, remote: Remote, remoteDevice: Int?, broadcast: Boolean) = Unit
    override fun onSendCallMessage(recipientUuid: UUID, message: ByteArray, urgency: CallManager.CallMessageUrgency) = Unit
    override fun onSendCallMessageToGroup(groupId: ByteArray, message: ByteArray, urgency: CallManager.CallMessageUrgency, recipientUuids: MutableList<UUID>) = Unit
    override fun onSendCallMessageToAdhocGroup(
        message: ByteArray,
        urgency: CallManager.CallMessageUrgency,
        sendEndorsementsExpiration: Instant,
        ciphertextsByUuid: MutableMap<UUID, ByteArray>,
    ) = Unit
    override fun onSendHttpRequest(requestId: Long, url: String, method: CallManager.HttpMethod, headers: MutableList<org.signal.ringrtc.HttpHeader>?, body: ByteArray?) = Unit
    override fun onGroupCallRingUpdate(groupId: ByteArray, ringId: Long, sender: UUID, ringUpdate: CallManager.RingUpdate) = Unit
}

private fun ringRtcMediaDescription(
    type: String,
    ringRtcCallId: CallId,
    payload: ByteArray,
    candidates: List<ByteArray>,
    remoteDeviceId: Int,
    forceTurnOnly: Boolean,
): NotrusCallMediaDescription =
    NotrusCallMediaDescription(
        type = type,
        sdp = ringRtcPlaceholderSdp(type),
        iceCandidates = emptyList(),
        iceCandidatePolicy = if (forceTurnOnly) "relay-only" else "all-candidates",
        ringRtcCallId = ringRtcCallId.longValue(),
        ringRtcPayload = Base64.encodeToString(payload, Base64.NO_WRAP),
        ringRtcIceCandidates = candidates.map { Base64.encodeToString(it, Base64.NO_WRAP) },
        ringRtcRemoteDeviceId = remoteDeviceId,
    )

private fun ringRtcIceCandidateDescription(
    ringRtcCallId: CallId,
    candidates: List<ByteArray>,
    remoteDeviceId: Int,
    forceTurnOnly: Boolean,
): NotrusCallMediaDescription =
    NotrusCallMediaDescription(
        type = "ice-candidate",
        sdp = ringRtcPlaceholderSdp("ice-candidate"),
        iceCandidates = emptyList(),
        iceCandidatePolicy = if (forceTurnOnly) "relay-only" else "all-candidates",
        ringRtcCallId = ringRtcCallId.longValue(),
        ringRtcPayload = null,
        ringRtcIceCandidates = candidates.map { Base64.encodeToString(it, Base64.NO_WRAP) },
        ringRtcRemoteDeviceId = remoteDeviceId,
    )

private fun ringRtcOpaqueMessageDescription(
    payload: ByteArray,
    remoteDeviceId: Int,
    forceTurnOnly: Boolean,
): NotrusCallMediaDescription =
    NotrusCallMediaDescription(
        type = "opaque",
        sdp = ringRtcPlaceholderSdp("opaque"),
        iceCandidates = emptyList(),
        iceCandidatePolicy = if (forceTurnOnly) "relay-only" else "all-candidates",
        ringRtcCallId = null,
        ringRtcPayload = Base64.encodeToString(payload, Base64.NO_WRAP),
        ringRtcIceCandidates = emptyList(),
        ringRtcRemoteDeviceId = remoteDeviceId,
    )

private fun ringRtcPlaceholderSdp(type: String): String =
    listOf(
        "v=0",
        "o=notrus-ringrtc 0 0 IN IP4 0.0.0.0",
        "s=Notrus Signal RingRTC opaque $type",
        "t=0 0",
        "a=notrus-media-engine:signal-ringrtc-call-manager",
        "a=notrus-identity-binding:notrus-signed-call-signal-v1",
    ).joinToString("\r\n") + "\r\n"

private fun NotrusCallMediaDescription.requireRingRtcPayloadBytes(role: String): ByteArray =
    ringRtcPayload
        ?.let { Base64.decode(it, Base64.NO_WRAP) }
        ?: throw IllegalStateException("The RingRTC $role payload is missing.")

private fun NotrusCallMediaDescription.ringRtcIceCandidateBytes(): List<ByteArray> =
    ringRtcIceCandidates.map { Base64.decode(it, Base64.NO_WRAP) }

private fun defensiveAudioConfig(): AudioConfig =
    AudioConfig().apply {
        val xiaomiSafeMode = AndroidAudioDiagnostics.isKnownXiaomiWebRtcCrashRuntime()
        useOboe = xiaomiSafeMode
        useSoftwareAec = xiaomiSafeMode
        useSoftwareNs = xiaomiSafeMode
        useInputLowLatency = !xiaomiSafeMode
        useInputVoiceComm = true
    }

private fun ringRtcIdentityBytes(userId: String): ByteArray =
    MessageDigest.getInstance("SHA-256")
        .digest("notrus-ringrtc-identity:$userId".toByteArray(Charsets.UTF_8))

private fun ringRtcUuid(userId: String): UUID {
    val digest = ringRtcIdentityBytes(userId)
    val msb = digest.take(8).fold(0L) { acc, byte -> (acc shl 8) or (byte.toLong() and 0xff) }
    val lsb = digest.drop(8).take(8).fold(0L) { acc, byte -> (acc shl 8) or (byte.toLong() and 0xff) }
    return UUID(msb, lsb)
}

private fun ensureRingRtcInitialized(context: Context) {
    if (ringRtcInitialized.get()) {
        return
    }
    synchronized(ringRtcInitLock) {
        if (ringRtcInitialized.get()) {
            return
        }
        CallManager.initialize(
            context.applicationContext,
            object : Log.Logger {
                override fun v(tag: String, message: String, throwable: Throwable?) {
                    AndroidLog.v(tag, message, throwable)
                }

                override fun d(tag: String, message: String, throwable: Throwable?) {
                    AndroidLog.d(tag, message, throwable)
                }

                override fun i(tag: String, message: String, throwable: Throwable?) {
                    AndroidLog.i(tag, message, throwable)
                }

                override fun w(tag: String, message: String, throwable: Throwable?) {
                    AndroidLog.w(tag, message, throwable)
                }

                override fun e(tag: String, message: String, throwable: Throwable?) {
                    AndroidLog.e(tag, message, throwable)
                }
            },
            mapOf(
                "RingRTC-PruneTurnPorts" to "Enabled",
                "WebRTC-Bwe-ProbingConfiguration" to "skip_if_est_larger_than_fraction_of_max:0.99",
                "WebRTC-IncreaseIceCandidatePriorityHostSrflx" to "Enabled",
            ),
        )
        ringRtcInitialized.set(true)
    }
}

private const val RINGRTC_LOCAL_DEVICE_ID = 1
private const val RINGRTC_AUDIO_LEVEL_INTERVAL_MS = 100
private val RINGRTC_DRED_DURATION_SECONDS: Byte = 0
private const val RINGRTC_SIGNAL_TIMEOUT_MS = 8_000L
private const val RINGRTC_ICE_COLLECT_MS = 1_200L
private const val RINGRTC_AUDIO_ENABLE_RETRY_COUNT = 12
private const val RINGRTC_AUDIO_ENABLE_RETRY_DELAY_MS = 250L
private val ringRtcInitialized = AtomicBoolean(false)
private val ringRtcInitLock = Any()
