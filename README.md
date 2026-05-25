# Notrus

Notrus is a self-hostable, native-first encrypted messenger project with:

- a relay that stores ciphertext, attachment blobs, transparency data, device records, and abuse-control state
- a native macOS client in [`native/macos/NotrusMac`](native/macos/NotrusMac)
- a native Android client in [`native/android/NotrusAndroid`](native/android/NotrusAndroid)
- a standards protocol core in [`native/protocol-core`](native/protocol-core)

Current production-target protocol choices:

- direct chats: `signal-pqxdh-double-ratchet-v1`
- groups: `mls-rfc9420-v1`

This repository is native-only. The earlier browser client is not part of the current product surface.

## Beta Status

Notrus is currently **beta software**.

That means:

- the core architecture and security paths are implemented and test-gated
- the real clients use the intended privacy/auth routing path
- major trust-model controls are in place
- remaining work is focused on stable-release maturity, operations, and external confidence signals

Notrus is designed for private end-to-end encrypted messaging and includes modern cryptographic protections, including post-quantum hybrid direct-message session setup. The relay still sees some metadata, the project is not independently audited, and it is not recommended as the only emergency channel.

Read before use:

- [HOW_TO_USE.md](HOW_TO_USE.md)
- [DISCLAIMER.md](DISCLAIMER.md)
- [LEGAL.md](LEGAL.md)
- [SECURITY.md](SECURITY.md)
- [docs/security/emergency-readiness.md](docs/security/emergency-readiness.md)
- [docs/security/metadata-exposure.md](docs/security/metadata-exposure.md)
- [docs/security/group-behavior.md](docs/security/group-behavior.md)
- [docs/security/local-message-search.md](docs/security/local-message-search.md)
- [docs/security/message-edit-delete.md](docs/security/message-edit-delete.md)
- [docs/security/known-limitations.md](docs/security/known-limitations.md)
- [SECURITY_SCANNER_STATUS.md](SECURITY_SCANNER_STATUS.md)
- [BETA_RELEASE_CHECKLIST.md](BETA_RELEASE_CHECKLIST.md)
- [RELEASE_NOTES.md](RELEASE_NOTES.md)
- [ROADMAP.md](ROADMAP.md)
- [ATTESTATION_SETUP.md](ATTESTATION_SETUP.md)
- [ADMIN_GUI.md](ADMIN_GUI.md)
- [docs/fdroid/README.md](docs/fdroid/README.md)
- [LICENSE](LICENSE)

## What Notrus Uses

- official Signal protocol components through `libsignal-protocol` for direct messaging
- OpenMLS for RFC 9420 MLS group messaging
- a standards-thread compatible group fanout transport (per-recipient Signal sealing inside `mls-rfc9420-v1` delivery) for client interoperability when native MLS state is unavailable
- TLS 1.3 for client-to-relay transport when HTTPS is configured
- Ed25519 transparency signing for relay key-directory events
- SwiftUI for the native macOS client
- Kotlin and Jetpack Compose for the native Android client
- Rust for the standards protocol helper/core

Notrus is not affiliated with or endorsed by any of those projects or vendors. See [LEGAL.md](LEGAL.md).

## Repository Layout

- Relay: [`server.js`](server.js)
- Witness: [`witness.js`](witness.js)
- macOS app: [`native/macos/NotrusMac/README.md`](native/macos/NotrusMac/README.md)
- Android app: [`native/android/NotrusAndroid/README.md`](native/android/NotrusAndroid/README.md)
- Standards core: [`native/protocol-core/README.md`](native/protocol-core/README.md)
- Security release notes: [`SECURITY_RELEASE.md`](SECURITY_RELEASE.md)
- Witness transparency: [`docs/security/witness-transparency.md`](docs/security/witness-transparency.md)
- Endpoint provider guide: [`docs/security/endpoint-provider-guide.md`](docs/security/endpoint-provider-guide.md)
- Release notes: [`RELEASE_NOTES.md`](RELEASE_NOTES.md)
- Roadmap: [`ROADMAP.md`](ROADMAP.md)

## Quick Start

Start the relay:

```bash
node server.js
```

Optional relay-operator API (disabled by default):

```bash
NOTRUS_ENABLE_ADMIN_API=true \
NOTRUS_ADMIN_API_TOKEN="replace-with-long-random-token" \
node server.js
```

When enabled, the relay exposes token-protected operator routes:

- `GET /api/admin/users`
- `POST /api/admin/users/:userId/unblock`
- `POST /api/admin/users/:userId/block`
- `POST /api/admin/users/:userId/delete`

Relay also serves a built-in relay operator console at:

- `/admin`
- `https://relay.notrus.cloud/admin` for the current hosted relay

Use header `X-Notrus-Admin-Token: <token>`.

Relay operator console capabilities and limits are documented in [ADMIN_GUI.md](ADMIN_GUI.md).

Local development relay origins:

- `http://127.0.0.1:3000`
- `http://localhost:3000`

Any non-local relay origin should use HTTPS.

Optional witness:

```bash
RELAY_ORIGIN=http://127.0.0.1:3000 npm run start:witness
```

Current hosted witness origin:

```text
https://witness.notrus.cloud
```

Witness graphical console:

```text
https://witness.notrus.cloud/witness
```

Public witness setup, read-only operator checks, health checks, and expected output are documented in [`docs/security/witness-transparency.md`](docs/security/witness-transparency.md).
Provider choices, limits, tradeoffs, and recommendations are documented in [`docs/security/endpoint-provider-guide.md`](docs/security/endpoint-provider-guide.md).

Optional attestation service (recommended for production-like trust posture):

```bash
npm run start:attestation
```

Build/package both native clients:

```bash
npm run build:protocol-core
npm run package:android-app
npm run package:mac-app
```

Artifacts:

- `dist/Notrus.app`
- `dist/Notrus.zip`
- `dist/Notrus-0.3.4-beta5.zip`
- `dist/android/Notrus-debug.apk`
- `dist/android/Notrus-release.apk`
- `dist/android/Notrus-0.3.4-beta5-debug.apk`
- `dist/android/Notrus-0.3.4-beta5-release.apk`

## Current Product Boundary

The relay is not trusted with:

- message plaintext
- attachment plaintext
- private identity keys
- local ratchet state
- recovery secrets

The relay still sees:

- account identifiers and public keys
- linked-device metadata
- opaque mailbox handles, short-lived delivery capabilities, and ciphertext routing state
- thread membership
- timestamps and traffic patterns

Emergency/high-risk boundary:

- Notrus is still under active development.
- Notrus has not completed a full independent security audit.
- Do not rely on Notrus as your only communication channel in emergencies.
- Keep at least one backup communication method.
- Relay availability depends on the selected or self-hosted relay.
- A compromised device can expose plaintext while the app is being used.
- Notification previews can expose message content if enabled.
- Account recovery and chat backup have different security properties.

Routine delivery traffic is intentionally narrower than the old model:

- bootstrap and registration carry richer device/integrity material
- routine sync, search, message, and attachment requests use short-lived session or delivery tokens
- routine message delivery uses an opaque mailbox handle plus encrypted payload, not stable sender and thread identifiers in the request body

Both native clients also expose an optional privacy mode that adds short random delays to routine network actions to weaken simple timing correlation.

Attestation posture:

- relay attestation verification support exists, but enforcement is operator-configured
- default startup does not enforce vendor attestation checks
- see [ATTESTATION_SETUP.md](ATTESTATION_SETUP.md) for current state, env flags, and strict-mode setup

Android distribution posture:

- the Android Gradle configuration does not include Firebase, Google Play Services, ads, closed-source analytics SDKs, or crash-reporting SDKs
- draft F-Droid metadata is prepared but disabled until a matching public release tag exists and the fdroiddata signing/build recipe is finalized
- F-Droid preparation notes live in [docs/fdroid/README.md](docs/fdroid/README.md)

Current native-client boundary:

- direct chats work across macOS and Android
- encrypted mailbox attachments on the standards direct path work on both native clients, using chunked encrypted transport for files up to 1 GB per attachment
- standards-group messaging works across macOS and Android through native MLS or compatible fanout transport, depending on client state
- both clients can read and send compatible standards-group traffic on the current relay policy path
- groups currently support up to 32 members by default; 3 to 12 members is the recommended beta test range
- Android background notifications use local sync/decrypt before rendering previews. Hidden content remains the default, and the optional reliable background delivery mode keeps an authenticated foreground service listener active instead of putting plaintext in any relay wake-up payload.
- macOS live sync subscribes to authenticated relay events, reconnects with a silent periodic fallback, and can post local hidden-by-default notifications after local sync/decrypt while Notrus is still running.
- Android and macOS now distinguish delivered/read state through relay delivery receipts, optional read receipts, and message info views for group receipt detail.
- Message info includes exact sent, delivered, and read timestamps where available. Read receipts are separately controlled for sending read confirmations to others and for showing read confirmations received from others.
- Android and macOS include an optional Haptic feedback setting for subtle local confirmation of sends, message actions, archive/delete/mute, privacy/read-receipt toggles, export/import success, and important warnings. Haptics are never the only state indicator.
- Local message search and cross-device message edit/delete remain stable-track features. Search must stay local-only, and edit/delete must use authenticated tombstone/edited events rather than silently rewriting history.
- One-to-one voice calls are present only as an experimental tester feature. Current builds include authenticated opaque call signaling, call UI, call history, microphone permission handling, local notifications, Android lock-screen call surfaces, Android foreground call service support, and RingRTC/native media experiments, but calls should not be treated as stable or emergency-ready. POCO/Xiaomi/Redmi HyperOS or Android 16 firmware is specifically not recommended for call testing unless diagnostics allow it, because native WebRTC/RingRTC audio paths have crashed or failed on that firmware.

## Recovery And Chat Backup

Notrus separates account recovery from chat-history transfer.

Account recovery restores the person:

1. Export a recovery archive from a trusted device.
2. Move it through a trusted channel.
3. Import it on the replacement device.
4. Revoke the old device or perform a recovery-authorized reset if needed.

Encrypted chat backup restores the past:

1. Export an encrypted chat backup from the active profile.
2. Use a separate strong backup passphrase.
3. Restore it only after the matching account exists locally.
4. Treat it as more sensitive than account recovery because it contains local message history, session/group state, cached decrypted messages, and attachment references.

Boundary:

- account recovery archives restore account identity material and future messaging continuity, not full readable history
- chat backups are the explicit path for old local message history and do not include the account recovery secret
- attachment blobs are not silently bundled into recovery archives

## Known Beta Limitations

- Android notifications now have notification channels, WorkManager fallback sync, boot/package rescheduling, tap-to-thread routing, dedupe by message id, and an optional reliable foreground background listener. Real devices can still delay or stop delivery under OEM battery policy, denied notification permission, data saver, or force-stop conditions, so this area still needs broader device burn-in before stable.
- macOS notifications are local app notifications only; APNs/third-party push is not used. Delivery can still depend on app sync, macOS notification permission, sleep, and relay availability. Notrus keeps running after the last Mac window is closed, but notifications are not expected after a full Quit/Command-Q.
- Account recovery and chat backup are now separate features. Full cross-platform restored-history behavior should still be tested carefully before relying on it for irreplaceable archives.
- Calls are experimental. Background incoming calls, lock-screen call UI containment, audio routing, ringtone/ringback state, connected timers, ghost-call cleanup, and cross-platform Android/macOS media still need physical-device burn-in. On POCO/Xiaomi/Redmi HyperOS or Android 16 firmware, call support may be blocked or fail defensively because native audio paths have shown crashes.
- Local message search is not advertised as complete in this beta. When implemented, it must search only local decrypted history and must not contact the relay.
- Delete-for-everyone and message edit are not advertised as complete in this beta. Local single-message deletion is local-only; cross-device history mutation needs authenticated protocol events and tombstones.

## Verification Commands

```bash
npm run test:beta-readiness
```

Extended command set:

```bash
npm run generate:crypto-vectors
npm run test:protocol-core
npm run test:client-surfaces
npm run test:metadata-boundary
npm run test:content-boundary
npm run test:adversarial-inputs
npm run test:abuse-controls
npm run test:device-membership
npm run test:attestation-service
npm run test:attestation-enforcement
npm run test:release-governance
npm run test:security-suite
npm run test:stable-polish-gate
```

Native checks:

```bash
swift test --package-path native/macos/NotrusMac
swift build --package-path native/macos/NotrusMac
cd native/android/NotrusAndroid && ./gradlew testDebugUnitTest connectedDebugAndroidTest
```

## Security And Release Docs

- Threat model: [THREAT_MODEL.md](THREAT_MODEL.md)
- Security model: [SECURITY.md](SECURITY.md)
- Security checklist: [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md)
- Beta release checklist: [BETA_RELEASE_CHECKLIST.md](BETA_RELEASE_CHECKLIST.md)
- Stable release checklist: [STABLE_RELEASE_CHECKLIST.md](STABLE_RELEASE_CHECKLIST.md)
- Crypto contract: [CRYPTO_SPEC.md](CRYPTO_SPEC.md)
- Protocol migration: [PROTOCOL_MIGRATION.md](PROTOCOL_MIGRATION.md)
- Metadata policy: [METADATA_POLICY.md](METADATA_POLICY.md)
- Device model: [DEVICE_MODEL.md](DEVICE_MODEL.md)
- Integrity policy: [INTEGRITY_POLICY.md](INTEGRITY_POLICY.md)
- Attestation setup: [ATTESTATION_SETUP.md](ATTESTATION_SETUP.md)
- Release security: [SECURITY_RELEASE.md](SECURITY_RELEASE.md)
- Release notes: [RELEASE_NOTES.md](RELEASE_NOTES.md)
- Product roadmap: [ROADMAP.md](ROADMAP.md)

## Non-Affiliation And Legal

Notrus is an independent software project. It is not affiliated with Signal, OpenAI, Apple, Google, Android, Cloudflare, or the editors and maintainers of MLS or libsignal.

Read:

- [LEGAL.md](LEGAL.md)
- [DISCLAIMER.md](DISCLAIMER.md)
- [LICENSE](LICENSE)
