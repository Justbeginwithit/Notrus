package com.notrus.android.model

import org.junit.Assert.assertEquals
import org.junit.Test

class SignalStateMergePolicyTest {
    @Test
    fun chatBackupRestoreKeepsCurrentPrekeysAndAddsMissingBackupSessions() {
        val current = SignalProtocolState(
            deviceId = 7,
            identityKeyPair = "current-identity-keypair",
            knownIdentities = mapOf("bob" to "current-bob-identity"),
            kyberPreKeyId = 9,
            kyberPreKeyRecord = "current-kyber-record",
            preKeyId = 9,
            preKeyRecord = "current-prekey-record",
            registrationId = 10,
            senderKeys = mapOf("group" to "current-sender-key"),
            sessions = mapOf("bob" to "current-bob-session"),
            signedPreKeyId = 12,
            signedPreKeyRecord = "current-signed-prekey-record",
        )
        val backup = SignalProtocolState(
            deviceId = 7,
            identityKeyPair = "backup-identity-keypair",
            knownIdentities = mapOf(
                "alice" to "backup-alice-identity",
                "bob" to "backup-bob-identity",
            ),
            kyberPreKeyId = 8,
            kyberPreKeyRecord = "backup-kyber-record",
            preKeyId = 8,
            preKeyRecord = "backup-prekey-record",
            registrationId = 10,
            senderKeys = mapOf("legacy-group" to "backup-sender-key"),
            sessions = mapOf(
                "alice" to "backup-alice-session",
                "bob" to "backup-bob-session",
            ),
            signedPreKeyId = 11,
            signedPreKeyRecord = "backup-signed-prekey-record",
        )

        val merged = requireNotNull(
            SignalStateMergePolicy.mergeSignalStates(
                current = current,
                backup = backup,
            ),
        )

        assertEquals(9, merged.preKeyId)
        assertEquals("current-prekey-record", merged.preKeyRecord)
        assertEquals(9, merged.kyberPreKeyId)
        assertEquals("current-kyber-record", merged.kyberPreKeyRecord)
        assertEquals(12, merged.signedPreKeyId)
        assertEquals("current-signed-prekey-record", merged.signedPreKeyRecord)
        assertEquals("current-bob-session", merged.sessions["bob"])
        assertEquals("backup-alice-session", merged.sessions["alice"])
        assertEquals("current-bob-identity", merged.knownIdentities["bob"])
        assertEquals("backup-alice-identity", merged.knownIdentities["alice"])
        assertEquals("current-sender-key", merged.senderKeys["group"])
        assertEquals("backup-sender-key", merged.senderKeys["legacy-group"])
    }
}
