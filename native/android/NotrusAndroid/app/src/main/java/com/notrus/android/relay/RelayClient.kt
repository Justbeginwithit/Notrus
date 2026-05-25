package com.notrus.android.relay

import android.util.Base64
import com.notrus.android.model.AccountResetRequest
import com.notrus.android.model.AccountResetResponse
import com.notrus.android.model.AccountDeleteResponse
import com.notrus.android.model.AttachmentUploadRequest
import com.notrus.android.model.AttachmentUploadResponse
import com.notrus.android.model.AttachmentChunkRecord
import com.notrus.android.model.AttachmentChunkUploadResponse
import com.notrus.android.model.ClientIntegrityReport
import com.notrus.android.model.DeviceDescriptor
import com.notrus.android.model.DeviceRevokeResponse
import com.notrus.android.model.Jwk
import com.notrus.android.model.LocalIdentity
import com.notrus.android.model.PublicMlsKeyPackage
import com.notrus.android.model.RelayAbuseControls
import com.notrus.android.model.RelayCallsHealth
import com.notrus.android.model.RelayCallSignal
import com.notrus.android.model.RelayIceServer
import com.notrus.android.model.RelayIceServerConfig
import com.notrus.android.model.RelayMlsBootstrap
import com.notrus.android.model.RelayMlsWelcomeEnvelope
import com.notrus.android.model.RelayDeviceEvent
import com.notrus.android.model.RelayHealth
import com.notrus.android.model.RelayLinkedDevice
import com.notrus.android.model.RelayMessage
import com.notrus.android.model.RelayAttachment
import com.notrus.android.model.RelayReadReceipt
import com.notrus.android.model.RelayDeliveryReceipt
import com.notrus.android.model.RelaySecurityDevicesResponse
import com.notrus.android.model.RelaySession
import com.notrus.android.model.RelaySyncPayload
import com.notrus.android.model.RelayThread
import com.notrus.android.model.RelayTransparencySnapshot
import com.notrus.android.model.RelayUser
import com.notrus.android.model.RegisterResponse
import com.notrus.android.model.TransparencyEntry
import com.notrus.android.model.TransparencySignerInfo
import com.notrus.android.model.WitnessObservation
import com.notrus.android.serialization.NotrusJsonCodecs.jsonToSignalBundle
import com.notrus.android.serialization.NotrusJsonCodecs.signalBundleToJson
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLEncoder
import java.net.URL
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener

class RelayClient(
    private val origin: String,
    private val integrityReport: ClientIntegrityReport? = null,
    private val appInstanceId: String? = null,
    private val deviceDescriptor: DeviceDescriptor? = null,
    private val sessionToken: String? = null,
) {
    suspend fun health(): RelayHealth = withContext(Dispatchers.IO) {
        val json = request("/api/health")
        RelayHealth(
            ok = json.optBoolean("ok", false),
            abuseControls = RelayAbuseControls(
                powDifficultyBits = json.optJSONObject("abuseControls")?.optInt("powDifficultyBits"),
                powRequiredForRemoteUntrustedClients = json.optJSONObject("abuseControls")?.optBoolean("powRequiredForRemoteUntrustedClients"),
            ),
            calls = json.optJSONObject("calls")?.let { calls ->
                RelayCallsHealth(
                    enabled = calls.takeIf { it.has("enabled") && !it.isNull("enabled") }?.optBoolean("enabled"),
                    iceServerEndpoint = nullableString(calls, "iceServerEndpoint"),
                    maxDurationMs = nullableLong(calls, "maxDurationMs"),
                    maxSignalPayloadBytes = nullableLong(calls, "maxSignalPayloadBytes"),
                    retentionMs = nullableLong(calls, "retentionMs"),
                    signalingEnabled = calls.takeIf { it.has("signalingEnabled") && !it.isNull("signalingEnabled") }?.optBoolean("signalingEnabled"),
                    signalingProtocolVersion = nullableString(calls, "signalingProtocolVersion"),
                    stunConfigured = calls.takeIf { it.has("stunConfigured") && !it.isNull("stunConfigured") }?.optBoolean("stunConfigured"),
                    turnConfigured = calls.takeIf { it.has("turnConfigured") && !it.isNull("turnConfigured") }?.optBoolean("turnConfigured"),
                    turnCredentialMode = nullableString(calls, "turnCredentialMode"),
                    turnCredentialTtlMs = nullableLong(calls, "turnCredentialTtlMs"),
                    videoEnabled = calls.takeIf { it.has("videoEnabled") && !it.isNull("videoEnabled") }?.optBoolean("videoEnabled"),
                    voiceEnabled = calls.takeIf { it.has("voiceEnabled") && !it.isNull("voiceEnabled") }?.optBoolean("voiceEnabled"),
                )
            },
            androidKeyAttestationRequired = json.optJSONObject("attestation")?.optBoolean("androidKeyAttestationRequired"),
            androidPlayIntegrityRequired = json.optJSONObject("attestation")?.optBoolean("androidPlayIntegrityRequired"),
            appleDeviceCheckRequired = json.optJSONObject("attestation")?.optBoolean("appleDeviceCheckRequired"),
            attestationConfigured = json.optJSONObject("attestation")?.optBoolean("configured"),
            attestationRequired = json.optJSONObject("attestation")?.optBoolean("required"),
            directoryDiscoveryMode = json.optString("directoryDiscoveryMode").ifBlank { null },
            protocolLabel = json.optJSONObject("protocolPolicy")?.optString("label", "Unknown") ?: "Unknown",
            protocolNote = json.optJSONObject("protocolPolicy")?.optString("note", "") ?: "",
            transparencySigner = parseTransparencySigner(json.optJSONObject("transparency")?.optJSONObject("signer")),
            transportLabel = json.optJSONObject("transport")?.optString("tls", "unknown") ?: "unknown",
            users = json.optInt("users", 0),
            threads = json.optInt("threads", 0),
        )
    }

    suspend fun callIceServers(forceTurn: Boolean = false): RelayIceServerConfig = withContext(Dispatchers.IO) {
        val path = if (forceTurn) "/api/calls/ice-servers?routing=turn-only" else "/api/calls/ice-servers"
        val json = request(path, authorizationToken = requireSessionToken())
        RelayIceServerConfig(
            ok = json.optBoolean("ok", false),
            expiresAt = nullableString(json, "expiresAt"),
            iceServers = parseIceServers(json.optJSONArray("iceServers")),
            routingMode = nullableString(json, "routingMode"),
            stunConfigured = json.takeIf { it.has("stunConfigured") && !it.isNull("stunConfigured") }?.optBoolean("stunConfigured"),
            turnConfigured = json.takeIf { it.has("turnConfigured") && !it.isNull("turnConfigured") }?.optBoolean("turnConfigured"),
            turnCredentialMode = nullableString(json, "turnCredentialMode"),
            turnCredentialTtlMs = nullableLong(json, "turnCredentialTtlMs"),
        )
    }

    suspend fun register(identity: LocalIdentity): RegisterResponse = withContext(Dispatchers.IO) {
        val body = JSONObject()
            .put("userId", identity.id)
            .put("username", identity.username)
            .put("displayName", identity.displayName)
            .put("createdAt", identity.createdAt)
            .put("fingerprint", identity.fingerprint)
            .put("recoveryFingerprint", identity.recoveryFingerprint)
            .put("recoveryPublicJwk", jwk(identity.recoveryPublicJwk))
            .put("signingPublicJwk", jwk(identity.signingPublicJwk))
            .put("encryptionPublicJwk", jwk(identity.encryptionPublicJwk))
            .put("prekeyCreatedAt", identity.prekeyCreatedAt)
            .put("prekeyFingerprint", identity.prekeyFingerprint)
            .put("prekeyPublicJwk", jwk(identity.prekeyPublicJwk))
            .put("prekeySignature", identity.prekeySignature)
            .put("signalBundle", identity.standardsSignalBundle?.let(::signalBundleToJson))

        deviceDescriptor?.let { body.put("device", deviceJson(it)) }

        val response = request("/api/bootstrap/register", method = "POST", body = body, includeBootstrapHeaders = true)
        RegisterResponse(
            deviceEvents = parseDeviceEvents(response.optJSONArray("deviceEvents")),
            devices = parseDevices(response.optJSONArray("devices")),
            privacyMode = nullableString(response, "privacyMode"),
            session = parseSession(response.optJSONObject("session")),
            user = parseUser(response.optJSONObject("user") ?: JSONObject()),
        )
    }

    suspend fun resetAccount(request: AccountResetRequest): AccountResetResponse = withContext(Dispatchers.IO) {
        val body = JSONObject()
            .put("createdAt", request.createdAt)
            .put("displayName", request.displayName)
            .put("encryptionPublicJwk", jwk(request.encryptionPublicJwk))
            .put("fingerprint", request.fingerprint)
            .put("mlsKeyPackage", request.mlsKeyPackage?.let(::mlsKeyPackageJson))
            .put("prekeyCreatedAt", request.prekeyCreatedAt)
            .put("prekeyFingerprint", request.prekeyFingerprint)
            .put("prekeyPublicJwk", jwk(request.prekeyPublicJwk))
            .put("prekeySignature", request.prekeySignature)
            .put("recoveryFingerprint", request.recoveryFingerprint)
            .put("recoveryPublicJwk", jwk(request.recoveryPublicJwk))
            .put("recoverySignature", request.recoverySignature)
            .put("signalBundle", request.signalBundle?.let(::signalBundleToJson))
            .put("signingPublicJwk", jwk(request.signingPublicJwk))
            .put("userId", request.userId)
            .put("username", request.username)

        request.device?.let { body.put("device", deviceJson(it)) }

        val response = request("/api/bootstrap/account-reset", method = "POST", body = body, includeBootstrapHeaders = true)
        AccountResetResponse(
            deviceEvents = parseDeviceEvents(response.optJSONArray("deviceEvents")),
            devices = parseDevices(response.optJSONArray("devices")),
            ok = response.optBoolean("ok", false),
            privacyMode = nullableString(response, "privacyMode"),
            session = parseSession(response.optJSONObject("session")),
            user = parseUser(response.optJSONObject("user") ?: JSONObject()),
        )
    }

    suspend fun sync(): RelaySyncPayload = withContext(Dispatchers.IO) {
        val json = request("/api/sync/state", authorizationToken = requireSessionToken())
        RelaySyncPayload(
            directoryDiscoveryMode = json.optString("directoryDiscoveryMode").ifBlank { null },
            relayTime = json.optString("relayTime").ifBlank { null },
            users = parseUsers(json.optJSONArray("users")),
            threads = parseThreads(json.optJSONArray("threads")),
        )
    }

    suspend fun securityDevices(): RelaySecurityDevicesResponse = withContext(Dispatchers.IO) {
        val response = request("/api/security/devices", authorizationToken = requireSessionToken())
        RelaySecurityDevicesResponse(
            deviceEvents = parseDeviceEvents(response.optJSONArray("deviceEvents")),
            devices = parseDevices(response.optJSONArray("devices")),
        )
    }

    suspend fun transparency(): RelayTransparencySnapshot = withContext(Dispatchers.IO) {
        val response = request("/api/security/transparency", authorizationToken = requireSessionToken())
        RelayTransparencySnapshot(
            entryCount = response.takeIf { it.has("entryCount") }?.optInt("entryCount"),
            relayTime = nullableString(response, "relayTime"),
            transparencyEntries = parseTransparencyEntries(response.optJSONArray("transparencyEntries")),
            transparencyHead = nullableString(response, "transparencyHead"),
            transparencySignature = nullableString(response, "transparencySignature"),
            transparencySigner = parseTransparencySigner(response.optJSONObject("transparencySigner")),
        )
    }

    suspend fun searchDirectory(query: String): List<RelayUser> = withContext(Dispatchers.IO) {
        val encodedQuery = URLEncoder.encode(query.trim(), Charsets.UTF_8.name())
        val json = request("/api/directory/search?q=$encodedQuery", authorizationToken = requireSessionToken())
        parseUsers(json.optJSONArray("results"))
    }

    suspend fun createDirectThread(remoteContactHandle: String): String = withContext(Dispatchers.IO) {
        val response = request(
            "/api/routing/threads",
            method = "POST",
            authorizationToken = requireSessionToken(),
            body = JSONObject()
                .put("createdAt", Instant.now().toString())
                .put("id", UUID.randomUUID().toString().lowercase())
                .put("participantHandles", JSONArray().put(remoteContactHandle))
                .put("protocol", "signal-pqxdh-double-ratchet-v1")
                .put("title", "")
        )
        response.optString("threadId")
    }

    suspend fun postSignalMessage(
        mailboxHandle: String,
        deliveryCapability: String,
        messageKind: String,
        wireMessage: String,
    ): String = withContext(Dispatchers.IO) {
        val messageId = UUID.randomUUID().toString().lowercase()
        val response = request(
            "/api/mailboxes/$mailboxHandle/messages",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("createdAt", Instant.now().toString())
                .put("id", messageId)
                .put("messageKind", messageKind)
                .put("paddingBucket", nextTransportBucket(wireMessage.length))
                .put("protocol", "signal-pqxdh-double-ratchet-v1")
                .put("transportPadding", transportPadding(wireMessage.length))
                .put("wireMessage", wireMessage)
        )
        response.optString("messageId", messageId)
    }

    suspend fun postSignalMessageEdit(
        mailboxHandle: String,
        deliveryCapability: String,
        targetMessageId: String,
        messageKind: String,
        wireMessage: String,
    ): String = withContext(Dispatchers.IO) {
        val messageId = UUID.randomUUID().toString().lowercase()
        val response = request(
            "/api/mailboxes/$mailboxHandle/messages/$targetMessageId/edit",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("createdAt", Instant.now().toString())
                .put("id", messageId)
                .put("messageKind", messageKind)
                .put("paddingBucket", nextTransportBucket(wireMessage.length))
                .put("protocol", "signal-pqxdh-double-ratchet-v1")
                .put("transportPadding", transportPadding(wireMessage.length))
                .put("wireMessage", wireMessage),
        )
        response.optString("messageId", messageId)
    }

    suspend fun postMlsMessage(
        mailboxHandle: String,
        deliveryCapability: String,
        wireMessage: String,
    ): String = withContext(Dispatchers.IO) {
        val messageId = UUID.randomUUID().toString().lowercase()
        val response = request(
            "/api/mailboxes/$mailboxHandle/messages",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("createdAt", Instant.now().toString())
                .put("id", messageId)
                .put("messageKind", "mls-application")
                .put("paddingBucket", nextTransportBucket(wireMessage.length))
                .put("protocol", "mls-rfc9420-v1")
                .put("transportPadding", transportPadding(wireMessage.length))
                .put("wireMessage", wireMessage)
        )
        response.optString("messageId", messageId)
    }

    suspend fun postMlsMessageEdit(
        mailboxHandle: String,
        deliveryCapability: String,
        targetMessageId: String,
        wireMessage: String,
    ): String = withContext(Dispatchers.IO) {
        val messageId = UUID.randomUUID().toString().lowercase()
        val response = request(
            "/api/mailboxes/$mailboxHandle/messages/$targetMessageId/edit",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("createdAt", Instant.now().toString())
                .put("id", messageId)
                .put("messageKind", "mls-application")
                .put("paddingBucket", nextTransportBucket(wireMessage.length))
                .put("protocol", "mls-rfc9420-v1")
                .put("transportPadding", transportPadding(wireMessage.length))
                .put("wireMessage", wireMessage),
        )
        response.optString("messageId", messageId)
    }

    suspend fun deleteMessageForEveryone(
        mailboxHandle: String,
        deliveryCapability: String,
        messageId: String,
        deletedAt: String,
    ): Boolean = withContext(Dispatchers.IO) {
        val response = request(
            "/api/mailboxes/$mailboxHandle/messages/$messageId/delete",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject().put("deletedAt", deletedAt),
        )
        response.optBoolean("ok", false)
    }

    suspend fun postReadReceipt(
        mailboxHandle: String,
        deliveryCapability: String,
        lastReadMessageId: String,
        readAt: String,
    ): Boolean = withContext(Dispatchers.IO) {
        val response = request(
            "/api/mailboxes/$mailboxHandle/read-receipts",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("lastReadMessageId", lastReadMessageId)
                .put("readAt", readAt),
        )
        response.optBoolean("ok", false)
    }

    suspend fun postCallSignal(
        mailboxHandle: String,
        deliveryCapability: String,
        signal: RelayCallSignal,
    ): Boolean = withContext(Dispatchers.IO) {
        val response = request(
            "/api/mailboxes/$mailboxHandle/call-signals",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("callId", signal.callId)
                .put("createdAt", signal.createdAt)
                .put("encryptedPayload", signal.encryptedPayload)
                .put("eventId", signal.eventId)
                .put("kind", signal.kind)
                .put("signature", signal.signature),
        )
        response.optBoolean("ok", false)
    }

    suspend fun reportAbuse(
        reporterId: String,
        targetUserId: String,
        threadId: String?,
        messageIds: List<String>,
        reason: String,
    ): Boolean = withContext(Dispatchers.IO) {
        val body = JSONObject()
            .put("createdAt", Instant.now().toString())
            .put("messageIds", JSONArray().apply { messageIds.forEach { put(it) } })
            .put("reason", reason)
            .put("reporterId", reporterId)
            .put("targetUserId", targetUserId)
        threadId?.takeIf { it.isNotBlank() }?.let { body.put("threadId", it) }
        val response = request(
            "/api/reports",
            method = "POST",
            authorizationToken = requireSessionToken(),
            body = body,
        )
        response.optBoolean("ok", false)
    }

    suspend fun uploadAttachment(
        mailboxHandle: String,
        deliveryCapability: String,
        attachment: AttachmentUploadRequest,
    ): String = withContext(Dispatchers.IO) {
        val body = JSONObject()
            .put("byteLength", attachment.byteLength)
            .put("createdAt", attachment.createdAt)
            .put("id", attachment.id)
            .put("senderId", attachment.senderId)
            .put("sha256", attachment.sha256)
            .put("threadId", attachment.threadId)
            .put("transportPadding", attachment.transportPadding)

        attachment.ciphertext?.let { body.put("ciphertext", it) }
        attachment.iv?.let { body.put("iv", it) }
        attachment.transport?.let { body.put("transport", it) }
        attachment.chunkSize?.let { body.put("chunkSize", it) }
        attachment.chunkCount?.let { body.put("chunkCount", it) }
        if (attachment.chunks.isNotEmpty()) {
            body.put(
                "chunks",
                JSONArray().apply {
                    attachment.chunks.forEach { chunk ->
                        put(
                            JSONObject()
                                .put("byteLength", chunk.byteLength)
                                .put("index", chunk.index)
                                .put("iv", chunk.iv)
                                .put("sha256", chunk.sha256)
                        )
                    }
                }
            )
        }
        val response = request(
            "/api/mailboxes/$mailboxHandle/attachments",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = body,
        )
        parseAttachmentUploadResponse(response).attachmentId
    }

    suspend fun uploadAttachmentChunk(
        mailboxHandle: String,
        deliveryCapability: String,
        attachmentId: String,
        chunk: AttachmentChunkRecord,
    ): AttachmentChunkUploadResponse = withContext(Dispatchers.IO) {
        val response = request(
            "/api/mailboxes/$mailboxHandle/attachments/$attachmentId/chunks",
            method = "POST",
            authorizationToken = deliveryCapability,
            body = JSONObject()
                .put("byteLength", chunk.byteLength)
                .put("ciphertext", chunk.ciphertext)
                .put("index", chunk.index)
                .put("iv", chunk.iv)
                .put("sha256", chunk.sha256)
        )
        AttachmentChunkUploadResponse(
            ok = response.optBoolean("ok", false),
            attachmentId = response.optString("attachmentId"),
            index = response.optInt("index", -1),
        )
    }

    suspend fun fetchAttachment(
        mailboxHandle: String,
        deliveryCapability: String,
        attachmentId: String,
    ): RelayAttachment = withContext(Dispatchers.IO) {
        val response = request(
            "/api/mailboxes/$mailboxHandle/attachments/$attachmentId",
            authorizationToken = deliveryCapability,
        )
        parseRelayAttachment(response)
    }

    suspend fun fetchAttachmentChunk(
        mailboxHandle: String,
        deliveryCapability: String,
        attachmentId: String,
        index: Int,
    ): AttachmentChunkRecord = withContext(Dispatchers.IO) {
        val response = request(
            "/api/mailboxes/$mailboxHandle/attachments/$attachmentId/chunks/$index",
            authorizationToken = deliveryCapability,
        )
        parseAttachmentChunkRecord(response, includeCiphertext = true)
    }

    suspend fun revokeDevice(
        userId: String,
        signerDeviceId: String,
        targetDeviceId: String,
        createdAt: String,
        signature: String,
    ): DeviceRevokeResponse = withContext(Dispatchers.IO) {
        val response = request(
            "/api/devices/revoke",
            method = "POST",
            authorizationToken = requireSessionToken(),
            body = JSONObject()
                .put("createdAt", createdAt)
                .put("signature", signature)
                .put("signerDeviceId", signerDeviceId)
                .put("targetDeviceId", targetDeviceId)
                .put("userId", userId)
        )
        DeviceRevokeResponse(
            deviceEvents = parseDeviceEvents(response.optJSONArray("deviceEvents")),
            devices = parseDevices(response.optJSONArray("devices")),
            ok = response.optBoolean("ok", false),
            revokedDeviceId = response.optString("revokedDeviceId"),
        )
    }

    suspend fun deleteAccount(): AccountDeleteResponse = withContext(Dispatchers.IO) {
        val response = request(
            "/api/account/delete",
            method = "POST",
            authorizationToken = requireSessionToken(),
            body = JSONObject(),
        )
        AccountDeleteResponse(
            deletedAt = nullableString(response, "deletedAt"),
            deletedUsername = nullableString(response, "deletedUsername"),
            ok = response.optBoolean("ok", false),
            tombstoned = response.takeIf { it.has("tombstoned") }?.optBoolean("tombstoned"),
            tombstonedUsername = nullableString(response, "tombstonedUsername"),
            userId = response.optString("userId"),
        )
    }

    suspend fun registerNotificationWakeup(
        mode: String,
        platform: String,
        registrationId: String,
    ): Boolean = withContext(Dispatchers.IO) {
        if (mode.isBlank() || platform.isBlank() || registrationId.isBlank()) {
            return@withContext false
        }
        val response = request(
            "/api/notifications/register",
            method = "POST",
            authorizationToken = requireSessionToken(),
            body = JSONObject()
                .put("createdAt", Instant.now().toString())
                .put("mode", mode)
                .put("platform", platform)
                .put("registrationId", registrationId),
        )
        response.optBoolean("ok", false)
    }

    suspend fun unregisterNotificationWakeup(registrationId: String? = null): Boolean = withContext(Dispatchers.IO) {
        val body = JSONObject().put("createdAt", Instant.now().toString())
        registrationId?.takeIf { it.isNotBlank() }?.let { body.put("registrationId", it.trim()) }
        val response = request(
            "/api/notifications/unregister",
            method = "POST",
            authorizationToken = requireSessionToken(),
            body = body,
        )
        response.optBoolean("ok", false)
    }

    suspend fun streamEvents(
        onConnected: () -> Unit = {},
        onSync: (reason: String?, threadId: String?) -> Unit,
    ) = withContext(Dispatchers.IO) {
        val connection = URL(resolve("/api/events")).openConnection() as HttpURLConnection
        connection.requestMethod = "GET"
        connection.connectTimeout = 10_000
        connection.readTimeout = 0
        connection.setRequestProperty("Accept", "text/event-stream")
        connection.setRequestProperty("Cache-Control", "no-store")
        connection.setRequestProperty("Authorization", "Bearer ${requireSessionToken()}")

        val status = connection.responseCode
        if (status !in 200..299) {
            val payload = connection.errorStream?.use { BufferedReader(InputStreamReader(it)).readText() }.orEmpty()
            throw IllegalStateException(
                decodePayload(payload).optString("error", "Relay returned HTTP $status"),
            )
        }
        onConnected()

        var currentEvent: String? = null
        val dataLines = mutableListOf<String>()
        connection.inputStream.use { stream ->
            BufferedReader(InputStreamReader(stream)).use { reader ->
                while (currentCoroutineContext().isActive) {
                    val line = reader.readLine() ?: break
                    when {
                        line.isBlank() -> {
                            if ((currentEvent ?: "message") == "sync" && dataLines.isNotEmpty()) {
                                val payload = decodePayload(dataLines.joinToString("\n"))
                                onSync(
                                    payload.optString("reason").ifBlank { null },
                                    payload.optString("threadId").ifBlank { null },
                                )
                            }
                            currentEvent = null
                            dataLines.clear()
                        }

                        line.startsWith("event:") -> {
                            currentEvent = line.removePrefix("event:").trim()
                        }

                        line.startsWith("data:") -> {
                            dataLines += line.removePrefix("data:").trim()
                        }
                    }
                }
            }
        }
    }

    suspend fun fetchWitnessHead(witnessOrigin: String, relayOrigin: String): WitnessObservation? = withContext(Dispatchers.IO) {
        val encodedRelayOrigin = URLEncoder.encode(validateOrigin(relayOrigin), Charsets.UTF_8.name())
        val connection = URL("$witnessOrigin/api/witness/head?relayOrigin=$encodedRelayOrigin").openConnection() as HttpURLConnection
        connection.requestMethod = "GET"
        connection.connectTimeout = 10_000
        connection.readTimeout = 15_000
        connection.setRequestProperty("Accept", "application/json")
        val response = readResponse(connection)
        if (response.status !in 200..299) {
            return@withContext null
        }
        val latest = response.json.optJSONObject("latest") ?: return@withContext null
        WitnessObservation(
            entryCount = latest.takeIf { it.has("entryCount") }?.optInt("entryCount"),
            head = latest.optString("transparencyHead").ifBlank { null },
            observedAt = latest.optString("observedAt").ifBlank { null },
            origin = witnessOrigin.trimEnd('/'),
            status = "observed",
        )
    }

    private fun parseUsers(array: JSONArray?): List<RelayUser> {
        val users = mutableListOf<RelayUser>()
        val safeArray = array ?: JSONArray()
        for (index in 0 until safeArray.length()) {
            safeArray.optJSONObject(index)?.let { users += parseUser(it) }
        }
        return users
    }

    private fun parseIceServers(array: JSONArray?): List<RelayIceServer> {
        val servers = mutableListOf<RelayIceServer>()
        val safeArray = array ?: JSONArray()
        for (index in 0 until safeArray.length()) {
            val json = safeArray.optJSONObject(index) ?: continue
            val urls = when (val rawUrls = json.opt("urls")) {
                is JSONArray -> buildList {
                    for (urlIndex in 0 until rawUrls.length()) {
                        rawUrls.optString(urlIndex).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
                is String -> listOf(rawUrls).filter { it.isNotBlank() }
                else -> emptyList()
            }
            if (urls.isEmpty()) continue
            servers += RelayIceServer(
                urls = urls,
                username = nullableString(json, "username"),
                credential = nullableString(json, "credential"),
                credentialType = nullableString(json, "credentialType"),
            )
        }
        return servers
    }

    private fun parseUser(json: JSONObject): RelayUser =
        RelayUser(
            id = json.optString("id"),
            username = json.optString("username"),
            displayName = json.optString("displayName"),
            contactHandle = nullableString(json, "contactHandle"),
            contactHandleExpiresAt = nullableString(json, "contactHandleExpiresAt"),
            directoryCode = nullableString(json, "directoryCode"),
            fingerprint = json.optString("fingerprint"),
            createdAt = json.optString("createdAt"),
            updatedAt = nullableString(json, "updatedAt"),
            mlsKeyPackage = json.optJSONObject("mlsKeyPackage")?.let(::parseMlsKeyPackage),
            prekeyCreatedAt = nullableString(json, "prekeyCreatedAt"),
            prekeyFingerprint = nullableString(json, "prekeyFingerprint"),
            prekeyPublicJwk = json.optJSONObject("prekeyPublicJwk")?.let(::jsonJwk),
            prekeySignature = nullableString(json, "prekeySignature"),
            signingPublicJwk = json.optJSONObject("signingPublicJwk")?.let(::jsonJwk),
            encryptionPublicJwk = json.optJSONObject("encryptionPublicJwk")?.let(::jsonJwk),
            signalBundle = json.optJSONObject("signalBundle")?.let(::jsonToSignalBundle),
        )

    private fun parseThreads(array: JSONArray?): List<RelayThread> {
        val threads = mutableListOf<RelayThread>()
        val safeArray = array ?: JSONArray()
        for (index in 0 until safeArray.length()) {
            val json = safeArray.optJSONObject(index) ?: continue
            val participants = mutableListOf<String>()
            val participantArray = json.optJSONArray("participantIds") ?: JSONArray()
            for (participantIndex in 0 until participantArray.length()) {
                participantArray.optString(participantIndex).takeIf { it.isNotBlank() }?.let(participants::add)
            }

            val messages = mutableListOf<RelayMessage>()
            val messageArray = json.optJSONArray("messages") ?: JSONArray()
            for (messageIndex in 0 until messageArray.length()) {
                messageArray.optJSONObject(messageIndex)?.let { messageJson ->
                    messages += RelayMessage(
                        id = messageJson.optString("id"),
                        senderId = messageJson.optString("senderId"),
                        threadId = nullableString(messageJson, "threadId"),
                        createdAt = messageJson.optString("createdAt"),
                        messageKind = nullableString(messageJson, "messageKind"),
                        protocol = nullableString(messageJson, "protocol"),
                        wireMessage = nullableString(messageJson, "wireMessage"),
                        counter = messageJson.takeIf { it.has("counter") }?.optInt("counter"),
                        deletedBy = nullableString(messageJson, "deletedBy"),
                        deletedForEveryoneAt = nullableString(messageJson, "deletedForEveryoneAt"),
                        editOf = nullableString(messageJson, "editOf"),
                        epoch = messageJson.takeIf { it.has("epoch") }?.optInt("epoch"),
                    )
                }
            }
            val deliveryReceipts = mutableListOf<RelayDeliveryReceipt>()
            val deliveryReceiptArray = json.optJSONArray("deliveryReceipts") ?: JSONArray()
            for (receiptIndex in 0 until deliveryReceiptArray.length()) {
                deliveryReceiptArray.optJSONObject(receiptIndex)?.let { receiptJson ->
                    deliveryReceipts += RelayDeliveryReceipt(
                        userId = receiptJson.optString("userId"),
                        threadId = receiptJson.optString("threadId"),
                        lastDeliveredMessageId = receiptJson.optString("lastDeliveredMessageId"),
                        deliveredAt = receiptJson.optString("deliveredAt"),
                    )
                }
            }
            val readReceipts = mutableListOf<RelayReadReceipt>()
            val receiptArray = json.optJSONArray("readReceipts") ?: JSONArray()
            for (receiptIndex in 0 until receiptArray.length()) {
                receiptArray.optJSONObject(receiptIndex)?.let { receiptJson ->
                    readReceipts += RelayReadReceipt(
                        userId = receiptJson.optString("userId"),
                        threadId = receiptJson.optString("threadId"),
                        lastReadMessageId = receiptJson.optString("lastReadMessageId"),
                        readAt = receiptJson.optString("readAt"),
                    )
                }
            }
            val callSignals = mutableListOf<RelayCallSignal>()
            val callSignalArray = json.optJSONArray("callSignals") ?: JSONArray()
            for (signalIndex in 0 until callSignalArray.length()) {
                callSignalArray.optJSONObject(signalIndex)?.let { signalJson ->
                    callSignals += RelayCallSignal(
                        callId = signalJson.optString("callId"),
                        createdAt = signalJson.optString("createdAt"),
                        encryptedPayload = signalJson.optString("encryptedPayload"),
                        eventId = signalJson.optString("eventId"),
                        kind = signalJson.optString("kind"),
                        senderId = signalJson.optString("senderId"),
                        signature = signalJson.optString("signature"),
                        threadId = signalJson.optString("threadId"),
                    )
                }
            }

            val lastActivity = buildList {
                add(json.optString("createdAt"))
                messages.forEach { add(it.createdAt) }
                callSignals.forEach { add(it.createdAt) }
            }.filter { it.isNotBlank() }.maxOrNull() ?: json.optString("createdAt", Instant.now().toString())

            threads += RelayThread(
                deliveryCapability = nullableString(json, "deliveryCapability"),
                deliveryCapabilityExpiresAt = nullableString(json, "deliveryCapabilityExpiresAt"),
                id = json.optString("id"),
                mailboxHandle = nullableString(json, "mailboxHandle"),
                mailboxHandleExpiresAt = nullableString(json, "mailboxHandleExpiresAt"),
                mlsBootstrap = json.optJSONObject("mlsBootstrap")?.let(::parseMlsBootstrap),
                title = json.optString("title"),
                protocol = json.optString("protocol", "unknown"),
                createdAt = json.optString("createdAt", Instant.now().toString()),
                createdBy = json.optString("createdBy"),
                participantIds = participants,
                attachmentCount = (json.optJSONArray("attachments") ?: JSONArray()).length(),
                callSignals = callSignals.sortedBy { it.createdAt },
                messages = messages.sortedBy { it.createdAt },
                deliveryReceipts = deliveryReceipts,
                readReceipts = readReceipts,
            )
        }
        return threads.sortedByDescending { thread ->
            thread.messages.lastOrNull()?.createdAt ?: thread.createdAt
        }
    }

    private fun parseDevices(array: JSONArray?): List<RelayLinkedDevice> {
        val devices = mutableListOf<RelayLinkedDevice>()
        val safeArray = array ?: JSONArray()
        for (index in 0 until safeArray.length()) {
            val json = safeArray.optJSONObject(index) ?: continue
            val id = nullableString(json, "id") ?: continue
            val createdAt = nullableString(json, "createdAt") ?: Instant.now().toString()
            devices += RelayLinkedDevice(
                attestationNote = nullableString(json, "attestationNote"),
                attestationStatus = nullableString(json, "attestationStatus"),
                attestedAt = nullableString(json, "attestedAt"),
                createdAt = createdAt,
                current = json.optBoolean("current", false),
                id = id,
                label = nullableString(json, "label") ?: "Unknown device",
                platform = nullableString(json, "platform") ?: "unknown",
                revokedAt = nullableString(json, "revokedAt"),
                riskLevel = nullableString(json, "riskLevel") ?: "unknown",
                storageMode = nullableString(json, "storageMode"),
                updatedAt = nullableString(json, "updatedAt") ?: createdAt,
            )
        }
        return devices
    }

    private fun parseSession(json: JSONObject?): RelaySession? {
        val value = json ?: return null
        val expiresAt = value.optString("expiresAt").ifBlank { return null }
        val privacyMode = value.optString("privacyMode").ifBlank { return null }
        val sessionId = value.optString("sessionId").ifBlank { return null }
        val token = value.optString("token").ifBlank { return null }
        return RelaySession(
            expiresAt = expiresAt,
            privacyMode = privacyMode,
            sessionId = sessionId,
            token = token,
        )
    }

    private fun parseMlsKeyPackage(json: JSONObject): PublicMlsKeyPackage =
        PublicMlsKeyPackage(
            ciphersuite = json.optString("ciphersuite"),
            keyPackage = json.optString("keyPackage"),
        )

    private fun parseAttachmentUploadResponse(json: JSONObject): AttachmentUploadResponse =
        AttachmentUploadResponse(
            ok = json.optBoolean("ok", false),
            attachmentId = json.optString("attachmentId"),
        )

    private fun parseAttachmentChunkRecord(json: JSONObject, includeCiphertext: Boolean = false): AttachmentChunkRecord =
        AttachmentChunkRecord(
            byteLength = json.optInt("byteLength", 0),
            ciphertext = if (includeCiphertext) json.optString("ciphertext").ifBlank { null } else null,
            index = json.optInt("index", -1),
            iv = json.optString("iv"),
            sha256 = json.optString("sha256"),
        )

    private fun parseRelayAttachment(json: JSONObject): RelayAttachment =
        RelayAttachment(
            byteLength = json.optInt("byteLength", 0),
            ciphertext = json.optString("ciphertext").ifBlank { null },
            createdAt = json.optString("createdAt"),
            id = json.optString("id"),
            iv = json.optString("iv").ifBlank { null },
            senderId = json.optString("senderId"),
            sha256 = json.optString("sha256"),
            threadId = json.optString("threadId"),
            transport = json.optString("transport").ifBlank { null },
            chunkSize = json.takeIf { it.has("chunkSize") && !it.isNull("chunkSize") }?.optInt("chunkSize"),
            chunkCount = json.takeIf { it.has("chunkCount") && !it.isNull("chunkCount") }?.optInt("chunkCount"),
            chunks = buildList {
                val chunksJson = json.optJSONArray("chunks") ?: JSONArray()
                for (index in 0 until chunksJson.length()) {
                    chunksJson.optJSONObject(index)?.let { add(parseAttachmentChunkRecord(it)) }
                }
            },
        )

    private fun requireSessionToken(): String =
        sessionToken?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("The Notrus relay session expired. Bootstrap the session again on Android.")

    private fun nextTransportBucket(visibleSize: Int): Int =
        listOf(512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)
            .firstOrNull { visibleSize <= it }
            ?: maxOf(visibleSize, 65536)

    private fun transportPadding(visibleSize: Int): String? {
        val target = nextTransportBucket(visibleSize)
        val deficit = (target - visibleSize).coerceAtLeast(0)
        if (deficit <= 32) {
            return null
        }
        val seed = UUID.randomUUID().toString().replace("-", "")
        return buildString(capacity = deficit) {
            while (length < deficit) {
                append(seed)
            }
        }.take(deficit)
    }

    private fun parseTransparencyEntries(array: JSONArray?): List<TransparencyEntry> {
        val entries = mutableListOf<TransparencyEntry>()
        val safeArray = array ?: JSONArray()
        for (index in 0 until safeArray.length()) {
            val json = safeArray.optJSONObject(index) ?: continue
            entries += TransparencyEntry(
                createdAt = json.optString("createdAt"),
                entryHash = json.optString("entryHash"),
                fingerprint = json.optString("fingerprint"),
                kind = json.optString("kind"),
                prekeyFingerprint = nullableString(json, "prekeyFingerprint"),
                previousHash = nullableString(json, "previousHash"),
                sequence = json.optInt("sequence", index + 1),
                userId = json.optString("userId"),
                username = json.optString("username"),
            )
        }
        return entries
    }

    private fun nullableString(json: JSONObject, key: String): String? =
        if (!json.has(key) || json.isNull(key)) {
            null
        } else {
            sanitizeOptionalString(json.opt(key))
        }

    private fun nullableLong(json: JSONObject, key: String): Long? =
        if (!json.has(key) || json.isNull(key)) {
            null
        } else {
            json.optLong(key)
        }

    private fun sanitizeOptionalString(value: Any?): String? {
        val text = when (value) {
            null, JSONObject.NULL -> null
            else -> value.toString()
        }?.trim() ?: return null
        if (text.isBlank()) {
            return null
        }
        return when (text.lowercase()) {
            "null", "nil", "undefined" -> null
            else -> text
        }
    }

    private fun parseTransparencySigner(json: JSONObject?): TransparencySignerInfo? {
        val value = json ?: return null
        val algorithm = value.optString("algorithm").ifBlank { return null }
        val keyId = value.optString("keyId").ifBlank { return null }
        val publicKeyRaw = value.optString("publicKeyRaw").ifBlank { return null }
        val publicKeySpki = value.optString("publicKeySpki").ifBlank { return null }
        return TransparencySignerInfo(
            algorithm = algorithm,
            keyId = keyId,
            publicKeyRaw = publicKeyRaw,
            publicKeySpki = publicKeySpki,
        )
    }

    private fun parseDeviceEvents(array: JSONArray?): List<RelayDeviceEvent> {
        val events = mutableListOf<RelayDeviceEvent>()
        val safeArray = array ?: JSONArray()
        for (index in 0 until safeArray.length()) {
            val json = safeArray.optJSONObject(index) ?: continue
            events += RelayDeviceEvent(
                actorDeviceId = json.optString("actorDeviceId").ifBlank { null },
                createdAt = json.optString("createdAt"),
                deviceId = json.optString("deviceId"),
                id = json.optString("id"),
                kind = json.optString("kind"),
                label = json.optString("label").ifBlank { null },
                platform = json.optString("platform").ifBlank { null },
                revokedAt = json.optString("revokedAt").ifBlank { null },
            )
        }
        return events
    }

    private fun mlsKeyPackageJson(bundle: PublicMlsKeyPackage): JSONObject =
        JSONObject()
            .put("ciphersuite", bundle.ciphersuite)
            .put("keyPackage", bundle.keyPackage)

    private fun parseMlsBootstrap(json: JSONObject): RelayMlsBootstrap {
        val welcomes = mutableListOf<RelayMlsWelcomeEnvelope>()
        val welcomeArray = json.optJSONArray("welcomes") ?: JSONArray()
        for (index in 0 until welcomeArray.length()) {
            val welcomeJson = welcomeArray.optJSONObject(index) ?: continue
            val toUserId = welcomeJson.optString("toUserId").trim()
            val welcome = welcomeJson.optString("welcome").trim()
            if (toUserId.isBlank() || welcome.isBlank()) {
                continue
            }
            welcomes += RelayMlsWelcomeEnvelope(
                toUserId = toUserId,
                welcome = welcome,
            )
        }
        return RelayMlsBootstrap(
            ciphersuite = json.optString("ciphersuite"),
            groupId = json.optString("groupId"),
            welcomes = welcomes,
        )
    }

    private fun jwk(value: Jwk): JSONObject =
        JSONObject()
            .put("crv", value.crv)
            .put("kty", value.kty)
            .put("x", value.x)
            .put("y", value.y)

    private fun jsonJwk(json: JSONObject): Jwk =
        Jwk(
            crv = json.optString("crv", "P-256"),
            kty = json.optString("kty", "EC"),
            x = json.optString("x"),
            y = json.optString("y"),
        )

    private fun deviceJson(device: DeviceDescriptor): JSONObject =
        JSONObject()
            .put("createdAt", device.createdAt)
            .put("id", device.id)
            .put("label", device.label)
            .put("platform", device.platform)
            .put("publicJwk", jwk(device.publicJwk))
            .put("riskLevel", device.riskLevel)
            .put("storageMode", device.storageMode)
            .put(
                "attestation",
                device.attestation?.let { attestation ->
                    JSONObject()
                        .put("certificateChain", JSONArray(attestation.certificateChain))
                        .put("generatedAt", attestation.generatedAt)
                        .put("keyFingerprint", attestation.keyFingerprint)
                        .put("keyRole", attestation.keyRole)
                        .put("proofPayload", attestation.proofPayload)
                        .put("proofSignature", attestation.proofSignature)
                        .put("publicJwk", jwk(attestation.publicJwk))
                }
            )

    private fun request(
        path: String,
        method: String = "GET",
        body: JSONObject? = null,
        authorizationToken: String? = null,
        includeBootstrapHeaders: Boolean = false,
    ): JSONObject {
        var attempt = 0
        while (true) {
            try {
                return requestOnce(
                    path = path,
                    method = method,
                    body = body,
                    authorizationToken = authorizationToken,
                    includeBootstrapHeaders = includeBootstrapHeaders,
                )
            } catch (error: IOException) {
                if (attempt >= 3) {
                    throw IllegalStateException("Could not connect to the relay at $origin after retrying. Check that the HTTPS tunnel is online and try again.", error)
                }
                Thread.sleep(listOf(350L, 900L, 1_800L)[attempt])
                attempt += 1
            }
        }
    }

    private fun requestOnce(
        path: String,
        method: String = "GET",
        body: JSONObject? = null,
        authorizationToken: String? = null,
        includeBootstrapHeaders: Boolean = false,
    ): JSONObject {
        val connection = open(path, method, body, authorizationToken = authorizationToken, includeBootstrapHeaders = includeBootstrapHeaders)
        val initial = readResponse(connection)
        if (initial.status == 428 && initial.json.optJSONObject("powChallenge") != null) {
            val challenge = initial.json.getJSONObject("powChallenge")
            val retried = open(
                path = path,
                method = method,
                body = body,
                authorizationToken = authorizationToken,
                includeBootstrapHeaders = includeBootstrapHeaders,
                extraHeaders = mapOf(
                    challenge.optString("tokenField", "X-Notrus-Pow-Token") to challenge.getString("token"),
                    challenge.optString("nonceField", "X-Notrus-Pow-Nonce") to solvePow(challenge),
                ),
            )
            val retriedResponse = readResponse(retried)
            if (retriedResponse.status !in 200..299) {
                throw IllegalStateException(retriedResponse.json.optString("error", "Relay returned HTTP ${retriedResponse.status}"))
            }
            return retriedResponse.json
        }

        if (initial.status !in 200..299) {
            throw IllegalStateException(initial.json.optString("error", "Relay returned HTTP ${initial.status}"))
        }
        return initial.json
    }

    private fun open(
        path: String,
        method: String,
        body: JSONObject?,
        authorizationToken: String? = null,
        includeBootstrapHeaders: Boolean = false,
        extraHeaders: Map<String, String> = emptyMap(),
    ): HttpURLConnection {
        val connection = URL(resolve(path)).openConnection() as HttpURLConnection
        connection.requestMethod = method
        connection.connectTimeout = 10_000
        connection.readTimeout = 15_000
        connection.setRequestProperty("Accept", "application/json")
        connection.setRequestProperty("Content-Type", "application/json")
        extraHeaders.forEach { (name, value) ->
            connection.setRequestProperty(name, value)
        }
        if (!authorizationToken.isNullOrBlank()) {
            connection.setRequestProperty("Authorization", "Bearer $authorizationToken")
        }
        if (includeBootstrapHeaders && !appInstanceId.isNullOrBlank()) {
            connection.setRequestProperty("X-Notrus-Instance-Id", appInstanceId)
        }
        if (includeBootstrapHeaders && deviceDescriptor != null) {
            connection.setRequestProperty("X-Notrus-Device-Id", deviceDescriptor.id)
        }
        if (includeBootstrapHeaders && integrityReport != null) {
            connection.setRequestProperty(
                "X-Notrus-Integrity",
                Base64.encodeToString(
                    JSONObject()
                        .put("bundleIdentifier", integrityReport.bundleIdentifier)
                        .put("codeSignatureStatus", integrityReport.codeSignatureStatus)
                        .put("deviceCheckStatus", integrityReport.deviceCheckStatus)
                        .put("deviceCheckToken", integrityReport.deviceCheckToken)
                        .put("deviceCheckTokenPresented", integrityReport.deviceCheckTokenPresented)
                        .put("playIntegrityToken", integrityReport.playIntegrityToken)
                        .put("playIntegrityTokenPresented", integrityReport.playIntegrityTokenPresented)
                        .put("generatedAt", integrityReport.generatedAt)
                        .put("note", integrityReport.note)
                        .put("riskLevel", integrityReport.riskLevel)
                        .toString()
                        .toByteArray(),
                    Base64.NO_WRAP,
                )
            )
        }
        connection.doInput = true

        if (body != null) {
            connection.doOutput = true
            connection.outputStream.use { stream ->
                stream.write(body.toString().toByteArray())
            }
        }
        return connection
    }

    private fun readResponse(connection: HttpURLConnection): RelayResponse {
        val status = connection.responseCode
        val stream = if (status in 200..299) {
            connection.inputStream
        } else {
            connection.errorStream ?: runCatching { connection.inputStream }.getOrNull()
        }
        val payload = stream?.use {
            BufferedReader(InputStreamReader(it)).readText()
        } ?: "{}"
        val json = decodePayload(payload)
        return RelayResponse(status = status, json = json)
    }

    private fun solvePow(challenge: JSONObject): String {
        val token = challenge.getString("token")
        val difficultyBits = challenge.getInt("difficultyBits")
        var counter = 0L
        while (counter < 50_000_000L) {
            val nonce = java.lang.Long.toHexString(counter)
            val digest = MessageDigest.getInstance("SHA-256").digest("$token:$nonce".toByteArray())
            if (leadingZeroBits(digest) >= difficultyBits) {
                return nonce
            }
            counter += 1
        }
        throw IllegalStateException("Unable to satisfy the relay proof-of-work challenge.")
    }

    private fun leadingZeroBits(bytes: ByteArray): Int {
        var count = 0
        for (value in bytes) {
            val byte = value.toInt() and 0xFF
            if (byte == 0) {
                count += 8
                continue
            }
            for (shift in 7 downTo 0) {
                if ((byte and (1 shl shift)) == 0) {
                    count += 1
                } else {
                    return count
                }
            }
        }
        return count
    }

    private fun resolve(path: String): String {
        val base = validateOrigin(origin)
        val uri = URI(base)
        return uri.resolve(path).toString()
    }

    companion object {
        private val localIpv4LoopbackHost = listOf(127, 0, 0, 1).joinToString(".")
        private val androidEmulatorHost = listOf(10, 0, 2, 2).joinToString(".")

        internal fun decodePayload(payload: String): JSONObject {
            val trimmed = payload.trim()
            val parsed = trimmed.takeIf { it.isNotBlank() }?.let { raw ->
                if (raw.startsWith("{") || raw.startsWith("[") || raw.startsWith("\"")) {
                    runCatching { JSONTokener(raw).nextValue() }.getOrElse { raw }
                } else {
                    raw
                }
            }
            return when (parsed) {
                is JSONObject -> parsed
                is JSONArray -> JSONObject().put("items", parsed)
                null -> JSONObject()
                else -> JSONObject()
                    .put("error", parsed.toString())
                    .put("message", parsed.toString())
            }
        }

        fun validateOrigin(candidate: String): String {
            val uri = URI(candidate.trim())
            val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Relay URL is missing a scheme.")
            val host = uri.host?.lowercase() ?: throw IllegalArgumentException("Relay URL is missing a host.")
            val isLocal =
                host == "localhost" ||
                host == androidEmulatorHost ||
                host == localIpv4LoopbackHost

            if (scheme != "https" && !(scheme == "http" && isLocal)) {
                throw IllegalArgumentException("Android only allows HTTPS relay origins, except local emulator/localhost HTTP during development.")
            }
            return uri.toString().trimEnd('/')
        }
    }
}

private data class RelayResponse(
    val status: Int,
    val json: JSONObject,
)
