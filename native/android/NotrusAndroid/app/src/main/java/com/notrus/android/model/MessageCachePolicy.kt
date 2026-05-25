package com.notrus.android.model

import java.time.Instant

object MessageCachePolicy {
    const val STATUS_CIPHERTEXT_STORED = "ciphertext-stored"

    fun isLocallyDeleted(record: ConversationThreadRecord?): Boolean =
        record?.purgedAt != null

    fun isArchived(record: ConversationThreadRecord?): Boolean =
        record?.hiddenAt != null && record.purgedAt == null

    fun canSkipLocalDecrypt(cached: CachedMessageState?): Boolean =
        localStateQuality(cached) >= 2

    fun shouldDisplayAfterLocalHistoryDelete(
        record: ConversationThreadRecord?,
        message: RelayMessage,
        cached: CachedMessageState?,
    ): Boolean {
        if (message.editOf != null) {
            return false
        }
        if (cached?.hidden == true) {
            return false
        }
        return shouldProcessAfterLocalHistoryDelete(record, message)
    }

    fun shouldProcessAfterLocalHistoryDelete(
        record: ConversationThreadRecord?,
        message: RelayMessage,
    ): Boolean {
        val purgedAt = record?.purgedAt ?: return true
        return !isoTimestampAtOrBefore(message.createdAt, purgedAt)
    }

    fun shouldRequireCacheForProcessedMessage(
        record: ConversationThreadRecord?,
        message: RelayMessage,
        cached: CachedMessageState?,
    ): Boolean =
        shouldProcessAfterLocalHistoryDelete(record, message) && !canSkipLocalDecrypt(cached)

    fun shouldListAfterLocalHistoryDelete(
        record: ConversationThreadRecord?,
        visibleMessageCount: Int,
        isSelected: Boolean,
    ): Boolean =
        record?.purgedAt == null || visibleMessageCount > 0 || isSelected

    fun attachRelayEnvelope(
        cached: CachedMessageState,
        message: RelayMessage,
    ): CachedMessageState =
        mergeCachedStates(
            existing = cached,
            incoming = relayEnvelopeOnly(message),
        )

    fun mergeRelayEnvelope(
        existing: CachedMessageState?,
        message: RelayMessage,
    ): CachedMessageState =
        mergeCachedStates(
            existing = existing,
            incoming = relayEnvelopeOnly(message),
        )

    fun mergeCachedStates(
        existing: CachedMessageState?,
        incoming: CachedMessageState?,
    ): CachedMessageState {
        if (existing == null) {
            return incoming ?: CachedMessageState(body = "", status = STATUS_CIPHERTEXT_STORED)
        }
        if (incoming == null) {
            return existing
        }
        val preferred = if (localStateQuality(incoming) >= localStateQuality(existing)) {
            incoming
        } else {
            existing
        }
        return preferred.copy(
            relayCounter = incoming.relayCounter ?: existing.relayCounter,
            relayCreatedAt = incoming.relayCreatedAt ?: existing.relayCreatedAt,
            relayEpoch = incoming.relayEpoch ?: existing.relayEpoch,
            relayMessageKind = incoming.relayMessageKind ?: existing.relayMessageKind,
            relayProtocol = incoming.relayProtocol ?: existing.relayProtocol,
            relaySenderId = incoming.relaySenderId ?: existing.relaySenderId,
            relayThreadId = incoming.relayThreadId ?: existing.relayThreadId,
            relayWireMessage = incoming.relayWireMessage ?: existing.relayWireMessage,
            editedAt = incoming.editedAt ?: existing.editedAt,
        )
    }

    fun mergeThreadCaches(
        existing: ConversationThreadRecord?,
        incoming: ConversationThreadRecord,
    ): ConversationThreadRecord {
        if (existing == null) {
            return incoming
        }
        val mergedCache = linkedMapOf<String, CachedMessageState>()
        val mergedCallHistory = linkedMapOf<String, CachedCallState>()
        existing.callHistory.forEach { (callId, cached) ->
            mergedCallHistory[callId] = cached
        }
        incoming.callHistory.forEach { (callId, cached) ->
            val existingCall = mergedCallHistory[callId]
            mergedCallHistory[callId] = if (existingCall == null || existingCall.createdAt <= cached.createdAt) cached else existingCall
        }
        existing.messageCache.forEach { (messageId, cached) ->
            mergedCache[messageId] = cached
        }
        incoming.messageCache.forEach { (messageId, cached) ->
            mergedCache[messageId] = mergeCachedStates(mergedCache[messageId], cached)
        }
        return incoming.copy(
            hiddenAt = incoming.hiddenAt,
            localTitle = incoming.localTitle ?: existing.localTitle,
            mutedAt = incoming.mutedAt,
            callHistory = mergedCallHistory,
            messageCache = mergedCache,
            purgedAt = incoming.purgedAt,
        )
    }

    private fun relayEnvelopeOnly(message: RelayMessage): CachedMessageState =
        CachedMessageState(
            body = "",
            relayCounter = message.counter,
            relayCreatedAt = message.createdAt.trim().takeIf(String::isNotBlank),
            relayEpoch = message.epoch,
            relayMessageKind = message.messageKind?.trim()?.takeIf(String::isNotBlank),
            relayProtocol = message.protocol?.trim()?.takeIf(String::isNotBlank),
            relaySenderId = message.senderId.trim().takeIf(String::isNotBlank),
            relayThreadId = message.threadId?.trim()?.takeIf(String::isNotBlank),
            relayWireMessage = message.wireMessage?.trim()?.takeIf(String::isNotBlank),
            status = STATUS_CIPHERTEXT_STORED,
        )

    private fun localStateQuality(cached: CachedMessageState?): Int {
        if (cached == null) {
            return -1
        }
        if (cached.hidden) {
            return 3
        }
        if (cached.status == "ok" && (cached.body.isNotBlank() || cached.attachments.isNotEmpty())) {
            return 3
        }
        if (cached.status == "missing-local-state" && cached.body.isNotBlank()) {
            return 2
        }
        if (cached.status != STATUS_CIPHERTEXT_STORED && cached.body.isNotBlank()) {
            return 1
        }
        return 0
    }

    private fun isoTimestampAtOrBefore(left: String, right: String): Boolean {
        val leftInstant = runCatching { Instant.parse(left) }.getOrNull()
        val rightInstant = runCatching { Instant.parse(right) }.getOrNull()
        if (leftInstant == null || rightInstant == null) {
            return left <= right
        }
        return !leftInstant.isAfter(rightInstant)
    }
}

object SignalStateMergePolicy {
    fun restoredIdentityForChatBackup(
        current: LocalIdentity,
        backup: ChatBackupIdentitySnapshot,
    ): LocalIdentity =
        current.copy(
            standardsSignalReady = current.standardsSignalReady ||
                current.standardsSignalState != null ||
                backup.standardsSignalState != null,
            standardsSignalBundle = current.standardsSignalBundle ?: backup.standardsSignalBundle,
            standardsSignalState = mergeSignalStates(
                current = current.standardsSignalState,
                backup = backup.standardsSignalState,
            ),
        )

    fun mergeSignalStates(
        current: SignalProtocolState?,
        backup: SignalProtocolState?,
    ): SignalProtocolState? {
        if (current == null) {
            return backup
        }
        if (backup == null) {
            return current
        }
        return current.copy(
            knownIdentities = backup.knownIdentities + current.knownIdentities,
            senderKeys = backup.senderKeys + current.senderKeys,
            sessions = backup.sessions + current.sessions,
        )
    }
}
