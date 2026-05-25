# Notrus Release Notes

## Unreleased

## v0.3.4-beta5 Refresh 5

Release date: 2026-05-25

This pre-release refresh supersedes Refresh 4 and publishes the current beta
branch with dependency bump PRs applied, refreshed Android/macOS artifacts,
large encrypted attachment work, faster sync/polish work, the current
experimental call surfaces, and a Rust lockfile cleanup for the remaining high
Dependabot advisory on unused optional `hpke-rs` libcrux packages.

### Main changes in this refresh

- Added chunked encrypted attachment transport and client handling for files up
  to 1 GB per attachment on the current native path. Background download and
  notification-triggered sync paths are improved, but still depend on Android
  and macOS background-execution limits.
- Improved normal-mode sync responsiveness with event-triggered sync, shorter
  call-sensitive debounce, foreground polling fallback, and background security
  refresh throttling so messages and call-state changes surface sooner.
- Added Android and macOS call surfaces: calls tab/history, full call screen,
  compact call pill, incoming/outgoing/ongoing call notifications, Android
  restricted lock-screen call Activity, foreground microphone call service,
  ringtone/ringback work, missed/ended/failed call entries, microphone
  permission UI, and call diagnostics.
- Added authenticated opaque call signaling, signed media descriptions,
  authenticated ICE/STUN/TURN discovery, TURN-only privacy-mode metadata, and
  RingRTC-based native media integration experiments.
- Added defensive Android call-audio lifecycle handling: native callback call-id
  binding, stale callback rejection, media-start timeout cleanup, route retry
  while RingRTC settles, and cancellation of stale mute/audio retry jobs.
- Improved Android UI/performance around bottom navigation, chat entry
  animation, search/composer styling, call overlay placement, and message-list
  scroll behavior.
- Added macOS call UI and notification polish, conversation info surfaces, and
  RingRTC desktop helper packaging.
- Separated account recovery from encrypted chat backup handling and hardened
  local history/cache behavior around imported/restored histories.
- Applied dependency bump PRs for GitHub Actions, Gradle wrapper 9.5.1,
  AndroidX test libraries, AndroidX core, Signal libraries 0.94.1, Rust
  `rand`, and Rust `serde_json`.
- Pruned the unused optional `hpke-rs` libcrux backend path from
  `Cargo.lock` with a local dependency-free stub so the release lockfile no
  longer carries vulnerable `libcrux-aead` or `libcrux-chacha20poly1305`
  packages while Notrus stays on the OpenMLS RustCrypto provider.

### Conservative call status

Calls are included for tester visibility, but they are **experimental** and
should not be marketed or relied on as stable voice communication yet.

- Do not describe calls as stable, production-ready, or emergency-ready.
- Do not rely on calls on POCO/Xiaomi/Redmi HyperOS or Android 16 firmware.
  Those devices have shown native WebRTC/RingRTC crashes or audio-stack
  failures; current builds may block or fail calls defensively there.
- Background incoming calls depend on the app process, foreground service or
  worker state, OS battery policy, notification permission, relay availability,
  and network conditions. They are not guaranteed after force-stop, OS kill,
  long idle, reboot without reopening Notrus, or aggressive OEM battery policy.
- Audio routing, microphone capture, ringtone/ringback state, connected timers,
  ghost-call cleanup, and cross-platform Android/macOS media still require more
  physical-device burn-in before release-quality claims.
- TURN is still required for many real networks, and call timing/routing
  metadata may be visible to the relay or TURN operator.
- Video calls and group calls remain out of scope.

### Refreshed artifacts

- macOS:
  - `dist/Notrus.app`
  - `dist/Notrus.zip`
  - `dist/Notrus-0.3.4-beta5.zip`
  - `dist/Notrus-macOS-0.3.4-beta5-refresh5.zip`
- Android:
  - `dist/android/Notrus-debug.apk`
  - `dist/android/Notrus-release.apk`
  - `dist/android/Notrus-0.3.4-beta5-debug.apk`
  - `dist/android/Notrus-0.3.4-beta5-release.apk`

### Validation snapshot

- `cargo build`
- `zsh scripts/build-protocol-core.sh`
- `source ../../../scripts/swift-env.sh && swift build`
- `./gradlew :app:testDebugUnitTest`
- `./gradlew lintDebug`
- `node scripts/test-security-suite.mjs`
- `node scripts/test-native-voice-calls.mjs`
- `node scripts/test-call-signaling.mjs`
- `node scripts/test-calls-complete-gate.mjs`
- `zsh scripts/package-android-app.sh`
- `zsh scripts/package-mac-app.sh`
- Android release APK v2 signature verification
- macOS deep codesign verification
- `git diff --check`

### Checksums

- `Notrus-0.3.4-beta5-release.apk`: `5c1f63985fd13a1f98cba24e5a5a6818cbeeb2572148589448652693da7d231b`
- `Notrus-0.3.4-beta5-debug.apk`: `1a63645afa48a519720d4c867695ebd8b0da2852e51ca883eefff09dd282dd01`
- `Notrus-macOS-0.3.4-beta5-refresh5.zip`: `7a56d64dc32676b72c789bac6371905a36c7d2b906a33e2d059d8ac87b3366e3`

### Earlier beta notes carried forward

- Added a stable-release polish gate covering Android/macOS performance, animation, UI, UX, loading, and perceived-quality requirements before stable.
- Added configurable subtle haptic feedback on Android and macOS for sends, message actions, archive/delete/mute, privacy/read-receipt toggles, export/import success, and important warnings.
- Improved Android chat performance by moving sync thread materialization off the UI thread, keeping message lazy-list rows keyed/content-typed, memoizing local search highlighting, and removing full content-size animation from message bubbles to reduce keyboard/list jitter.
- Improved macOS chat performance by rendering long message histories with `LazyVStack`, avoiding republishing unchanged sync lists, computing message-search match sets once per render, respecting Reduce Motion, and re-scrolling after layout settles so the newest synced message is visible.
- Added `npm run test:stable-polish-gate` as a static regression gate for stable-polish invariants.
- Moved the default hosted relay from the old ngrok URL to the stable Cloudflare-backed `https://relay.notrus.cloud` endpoint across Android, macOS, docs, and operator tooling.
- Added the public witness endpoint `https://witness.notrus.cloud` and a graphical witness console at `https://witness.notrus.cloud/witness`.
- Added a read-only witness operator model: the client-safe witness head endpoint stays public, while witness history and summary endpoints require `X-Notrus-Witness-Admin-Token` and fail closed when no witness admin token is configured.
- Added a relay operator console naming refresh with the stable hosted console link `https://relay.notrus.cloud/admin`.
- Added an endpoint provider guide covering Cloudflare Named Tunnel, Cloudflare Quick Tunnel, ngrok, DuckDNS + Caddy, and VPS/dedicated-host options, including current practical limits and recommended use cases.
- Added Cloudflare Tunnel routing for separate relay and witness hostnames through the same named tunnel.
- Documented current relay/witness origins, health endpoints, witness GUI usage, healthy witness output, warning signs, provider caveats, and the current Mac-backed infrastructure boundary.
- Fixed witness repeated-observation behavior so refreshing an unchanged transparency head preserves the observed signer and signature in the latest witness record.
- Added regression coverage for witness UI serving, witness read-only history token enforcement, and repeated signed-head observation preservation.
- Removed stale active ngrok wording from client defaults and macOS TLS error messaging.
- Added an emergency-trust gate that keeps Notrus at beta wording while clearly blocking stable or emergency-readiness claims unless independent audit and sustained reliability evidence exist.
- Added canonical security docs for emergency readiness, metadata exposure, relay operator powers, admin API limits, recovery/backup, notification privacy, Android/macOS local security, self-hosting, known limitations, audit status, and release verification.
- Added scanner-closure tracking for Semgrep, SonarCloud, CodeQL, dependency scanning, and secret scanning.
- Added regression coverage for old auth/IDOR classes across legacy routes, event streams, revoked devices, expired sessions, expired mailbox capabilities, and caller-supplied identity spoofing.
- Hardened event streaming so `/api/events` is session-bound and emits a generic sync-required signal instead of detailed thread or sender metadata.
- Tightened legacy compatibility routes so they require explicit relay opt-in instead of being silently available outside production.
- Added relay delivery receipts: when a recipient syncs ciphertext, the relay records a minimal delivered marker and broadcasts a generic sync-required event to the sender.
- Added Android/macOS delivered/read message summaries and message-info views with delivered, read, and not-delivered member detail for direct and group chats.
- Added exact sent, delivered, and read timestamps to message info where receipt data is available.
- Added separate Android/macOS settings for sending read confirmations to others and showing read confirmations received from others.
- Added macOS live sync parity and local notification support with hidden content by default, sender-only/full-preview settings, group preview control, and tap-to-thread routing.
- Hardened macOS live sync with a silent periodic fallback, kept the app running after the last window closes, requested notification permission earlier, suppresses foreground duplicate banners, and auto-scrolls conversations to the newest message after sync.
- Documented local-only search and authenticated edit/delete/tombstone requirements as stable-track work rather than claiming those features are finished.
- Fixed local archive/delete merge behavior so locally purged conversations are not recreated as archived by routine sync.

## v0.3.4-beta5 (draft security and reliability beta)

Release date: 2026-04-30

This draft beta release focuses on Android notification reliability, durable
local message/session persistence, account recovery and chat-backup handling,
archived-chat behavior, and refreshed Android/macOS artifacts. It also prepares
F-Droid-compatible metadata without claiming that Notrus is audited, anonymous,
or proven secure.

### Included artifacts

- macOS:
  - `dist/Notrus.app`
  - `dist/Notrus.zip`
  - `dist/Notrus-0.3.4-beta5.zip`
- Android:
  - `dist/android/Notrus-debug.apk`
  - `dist/android/Notrus-release.apk`
  - `dist/android/Notrus-0.3.4-beta5-debug.apk`
  - `dist/android/Notrus-0.3.4-beta5-release.apk`

### Security and privacy fixes

- Made Android notification preview decrypt non-committing, so background
  notification rendering cannot silently advance local secure-message session
  state before the foreground chat has durably cached the plaintext.
- Persist Android relay message wire-envelope metadata into the encrypted vault
  before notification acknowledgement/bookkeeping, preserving durable local
  ciphertext for later foreground materialization.
- Hardened Android sync/materialization so cached local plaintext is preserved
  when sync ordering, relay retention, or app updates change message counters.
- Changed Android foreground sync ordering so notification baseline state is
  written only after thread/session materialization has been persisted.
- Switched encrypted Android vault writes used by the notification/session path
  to synchronous commits before dependent notification bookkeeping continues.
- Fixed safety-number verification recovery on Android and macOS so verifying
  a changed contact identity preserves readable local chat history and refreshes
  secure-session material instead of deleting direct-thread records.
- Fixed Android archive-state merge behavior so restoring a chat clears the old
  `hiddenAt` state across later manual syncs and newly reopened direct chats.
- Kept notification content hidden by default; sender/preview modes still render
  only after local sync and local decrypt.

### Android background notifications

- Added a foreground `dataSync` background delivery service for the Android client. When Reliable background delivery is enabled, Notrus keeps an authenticated relay event listener alive and Android shows a persistent low-priority service notification.
- Kept WorkManager as the fallback path with periodic, rolling, and expedited sync jobs.
- Added boot/package-replaced rescheduling so notification workers and the optional background listener are restored after reboot or app update.
- Added a Settings toggle for Reliable background delivery.
- Kept hidden notification content as the default. Sender and preview modes still render only after local sync/decrypt.
- Improved notification dedupe so messages are marked notified only after a notification is actually posted, reducing missed-notification cases after permission or channel failures.
- Fixed a background-preview state bug where Android notification preview decrypt could advance local secure-message state before the foreground chat had cached the plaintext. Background preview decrypt is now non-committing, so opening the chat can still decrypt/cache the message normally.
- Persist relay message wire-envelope metadata into the encrypted Android vault before posting or acknowledging notification delivery, so notification-received messages have durable local ciphertext state for later foreground materialization.
- Hardened Android chat materialization so cached local plaintext is preserved when sync order/count changes across app updates or relay retention changes.
- Changed Android foreground sync ordering so notification seen/baseline state is written only after thread/session materialization has been persisted.
- Switched encrypted Android vault saves to synchronous commits so state writes complete before dependent notification bookkeeping continues.
- Replaced user-facing “Signal message” wording with Notrus/secure-message wording in Android error notices.

### Android chat management and UX

- Added Android archived chats, restore, mute, local conversation deletion, and
  single-message local deletion flows.
- Added Android read receipts with a user setting to turn them off for others.
- Added Android version/build identifiers in the app so repeated rebuilds of the
  same version are easier to distinguish during testing.
- Added Android About/settings surfaces with project and version information.
- Fixed the Android archived-chat regression where restored chats went back into
  Archived after manual sync, and deleted/recreated direct chats inherited old
  archive state.

### macOS recovery/import

- Fixed macOS Account Center import handling by using one mode-aware file importer for account recovery and encrypted chat backup.
- Added security-scoped file access while importing macOS recovery archives and chat backups, improving Finder/file-picker compatibility.
- Fixed safety-number verification recovery so Android and macOS preserve readable local chat history instead of deleting direct-thread records when a contact identity changes after account import/reset.
- Fixed Android archive-state persistence so restored chats stay restored after manual sync, and newly reopened direct chats no longer fall back into Archived because of an old `hiddenAt` timestamp.
- Documented the supported recovery sequence: import account recovery first, restore encrypted chat backup second, sync both clients, verify any security-number change, then use Reset secure session only if sending still fails.

### F-Droid preparation

- Added draft F-Droid metadata for `com.notrus.android`.
- Added Fastlane-compatible Android listing metadata and changelogs.
- Documented F-Droid build verification, screenshot location, dependency audit
  scope, and conservative security wording.
- Kept the F-Droid metadata disabled until a matching public release tag exists
  and the fdroiddata signing/build recipe is finalized.

### Verification

- `cd native/android/NotrusAndroid && ./gradlew clean assembleRelease`
- `./gradlew testDebugUnitTest`
- `npm run test:mac-app`
- `npm run test:client-surfaces`
- `npm run package:android-app`
- `npm run package:mac-app`
- F-Droid YAML parse and required-field check

### Remaining validation boundary

- Emulator validation passed, but physical-device closed-app/OEM battery behavior still needs device testing before this should be called fully production-reliable.
- This release is still a beta, not a stable or externally audited release.

## v0.3.3-beta4 (previous beta security release)

Release date: 2026-04-25

This is an important beta security update for the relay and refreshed native clients. It hardens legacy relay routes flagged by Semgrep AI, ships refreshed Android/macOS artifacts, and includes dependency updates from Dependabot.

### Included artifacts

- macOS:
  - `dist/Notrus.app`
  - `dist/Notrus.zip`
  - `dist/Notrus-0.3.3-beta4.zip`
- Android:
  - `dist/android/Notrus-debug.apk`
  - `dist/android/Notrus-release.apk`
  - `dist/android/Notrus-0.3.3-beta4-debug.apk`
  - `dist/android/Notrus-0.3.3-beta4-release.apk`

### Security fixes

- Hardened legacy relay routes that Semgrep AI flagged as IDOR / authorization risks:
  - `/api/sync`
  - `/api/threads`
  - `/api/threads/:threadId/messages`
  - `/api/threads/:threadId/attachments`
  - `/api/threads/:threadId/attachments/:attachmentId`
- Legacy routes now require a current session token when enabled and bind requested user/sender/fetch identity to the authenticated session.
- Production relays still keep legacy routes disabled unless `NOTRUS_ENABLE_LEGACY_API=true`; the hardened checks protect development and compatibility deployments too.

### Dependency updates

- Android Gradle Plugin: `8.10.0` -> `9.2.0`
- Gradle wrapper: `9.3.1` -> `9.4.1`
- Kotlin Compose plugin: `2.2.20` -> `2.3.21`
- Signal Android/libsignal: `0.91.0` -> `0.92.2`
- AndroidX WorkManager: `2.9.1` -> `2.11.2`
- AndroidX Lifecycle ViewModel Compose: `2.8.4` -> `2.10.0`
- Rust protocol core now declares `rand_core 0.10.1` while using the compatible `rand 0.9` RNG path required by the current libsignal revision.

### Verification snapshot

Executed and passing for this security update:

- `npm run test:retention-pruning`
- `npm run test:device-membership`
- `npm run test:abuse-controls`
- `npm run test:production-api-boundary`
- `npm run test:privacy-routing`
- `npm run test:adversarial-inputs`
- `npm run test:metadata-boundary`
- `npm run test:content-boundary`
- `cargo test --manifest-path native/protocol-core/Cargo.toml`
- `./gradlew :app:compileDebugKotlin`
- local Semgrep default error scan: `0 findings`
- `npm run package:android-app`
- `npm run package:mac-app`

### Known beta limitations

- Android notifications are implemented and configurable, but delivery reliability is still inconsistent on some devices and needs additional polish.
- Recovery import/export restores account identity material; it is not yet a full historical plaintext conversation migration path across devices.
- macOS local package builds are ad-hoc signed unless production signing/notarization credentials are configured; Apple may warn that local builds cannot be scanned for malware.

### Boundary reminder

- This is a beta security release, not a warranty-backed stable/GA release.
- Semgrep Cloud will mark findings fixed only after GitHub receives this commit and Semgrep reruns on the updated branch/release.
- See:
  - [BETA_RELEASE_CHECKLIST.md](BETA_RELEASE_CHECKLIST.md)
  - [STABLE_RELEASE_CHECKLIST.md](STABLE_RELEASE_CHECKLIST.md)
  - [SECURITY_RELEASE.md](SECURITY_RELEASE.md)

## v0.3.2-beta3

Release date: 2026-04-23

This release publishes the current relay + macOS + Android state, including relay operator Admin GUI capabilities, account continuity fixes, and updated beta boundary documentation.

### Included artifacts

- macOS:
  - `dist/Notrus.app`
  - `dist/Notrus.zip`
  - `dist/Notrus-0.3.2-beta3.zip`
- Android:
  - `dist/android/Notrus-debug.apk`
  - `dist/android/Notrus-release.apk`
  - `dist/android/Notrus-0.3.2-beta3-debug.apk`
  - `dist/android/Notrus-0.3.2-beta3-release.apk`

### What changed

- Relay/admin:
  - added built-in Admin GUI at `/admin` for relay-wide user listing and operator actions
  - documented admin API and GUI boundaries in [ADMIN_GUI.md](ADMIN_GUI.md)
  - improved blocked-account continuity and reactivation handling to reduce legacy split-account behavior
- Client UX/safety:
  - clearer username-conflict messaging differentiating relay conflict vs local vault conflict
  - improved decryption failure messaging for counter/session mismatch cases
- Android notification pipeline:
  - background sync and notification controls are wired in the app and relay routes
  - rolling/immediate WorkManager scheduling improvements included
- Docs:
  - updated beta boundary docs for admin controls, notification caveats, and import/export limitations
  - synchronized beta version labels (`0.3.2-beta3` / `0.3.2-beta.3`) across packaging metadata

### Known beta limitations (important)

- Android notifications are implemented and configurable, but delivery reliability is still inconsistent on some devices and needs additional polish.
- Recovery import/export restores account identity material; it is not yet a full historical plaintext conversation migration path across devices.

### Verification snapshot

Executed and passing for this release refresh:

- `node --check server.js`
- `./gradlew :app:compileDebugKotlin`
- `zsh scripts/build-mac-app.sh`
- `zsh scripts/package-android-app.sh`
- `zsh scripts/package-mac-app.sh`

### Boundary reminder

- This is a beta release, not a warranty-backed stable/GA release.
- Stable checklist section 12 remains maturity/operations evidence work, and section 13 remains external by definition.
- See:
  - [BETA_RELEASE_CHECKLIST.md](BETA_RELEASE_CHECKLIST.md)
  - [STABLE_RELEASE_CHECKLIST.md](STABLE_RELEASE_CHECKLIST.md)
  - [SECURITY_RELEASE.md](SECURITY_RELEASE.md)

## v0.3.1-beta2

Release date: 2026-04-22

This release ships refreshed native artifacts for both macOS and Android, clarifies attestation posture and setup, and fixes linked-device and layout issues reported during beta validation.

### Included artifacts

- macOS:
  - `dist/Notrus.app`
  - `dist/Notrus.zip`
  - `dist/Notrus-0.3.1-beta2.zip`
- Android:
  - `dist/android/Notrus-debug.apk`
  - `dist/android/Notrus-release.apk`
  - `dist/android/Notrus-0.3.1-beta2-debug.apk`
  - `dist/android/Notrus-0.3.1-beta2-release.apk`

### What changed

- macOS UI polish pass:
  - removed warm/brown cast from the current visual palette
  - fixed clipping/readability in account inventory rows (including long device identifiers)
  - rebalanced compose/new-thread and account-center sheet sizing to prevent left/right text cutoff
- Android linked-device fixes:
  - sanitized `"null"` / `"nil"` / `"undefined"` values in relay device payload rendering
  - improved fallback labels for missing device fields
  - explicit message when the current device is already marked revoked on relay state
- release/docs pass:
  - synchronized beta version labels (`0.3.1-beta2` / `0.3.1-beta.2`) across packaging and Android app metadata
  - added explicit attestation-state and enablement documentation for relay operators
  - updated usage and roadmap docs to include attestation deployment posture

### Attestation state in this release

- Default relay behavior is unchanged:
  - attestation verification is supported, but not enforced unless explicitly configured
  - without configuration, relay health reports `attestation.configured: false`
- Full setup and enforcement instructions are documented in:
  - [ATTESTATION_SETUP.md](ATTESTATION_SETUP.md)

### Verification snapshot

Executed and passing for this release refresh:

- `npm run test:mac-app`
- `./gradlew :app:compileDebugKotlin` (Android)
- `npm run test:attestation-service`
- `npm run test:attestation-enforcement`
- `npm run package:android-app`
- `npm run package:mac-app`

### Boundary reminder

- This is a beta release, not a warranty-backed stable/GA release.
- Stable checklist section 12 remains maturity/operations evidence work, and section 13 remains external by definition.
- See:
  - [BETA_RELEASE_CHECKLIST.md](BETA_RELEASE_CHECKLIST.md)
  - [STABLE_RELEASE_CHECKLIST.md](STABLE_RELEASE_CHECKLIST.md)
  - [SECURITY_RELEASE.md](SECURITY_RELEASE.md)
