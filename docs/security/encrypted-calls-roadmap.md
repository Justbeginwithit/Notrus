# Encrypted Calls Roadmap

Status: calls remain experimental. Authenticated call signaling, authenticated ICE/STUN/TURN configuration, Android/macOS call UI surfaces, microphone permission gates, local call notifications, Android foreground call service coverage, call-history surfaces, signed media descriptions, and TURN-only routing metadata exist, but real-world call delivery, lock-screen containment, cross-platform state convergence, ringtone/ringback behavior, connected timers, audio routing, and cross-platform media transport are still release blockers. Video and group calls remain future-feature checklists and release gates for Notrus.

Goal: add fully encrypted one-to-one voice calls first, then encrypted video calls later, without weakening the current messenger security model.

Calls must not be rushed into the stable text-messaging release. They add new metadata, IP leakage, battery, notification, NAT traversal, and security complexity. Normal text sync should be fast and reliable before call work ships to users.

Recommended order:

1. Make normal text sync faster in normal mode.
2. Add encrypted one-to-one voice calls.
3. Stabilize one-to-one voice calls.
4. Add encrypted one-to-one video calls later.
5. Consider group calls only after one-to-one voice and video are mature.

## Current Blocking Call Bug Checklist

These findings are active blockers. Calls must remain experimental until this checklist is closed with real Android/macOS device evidence.

### Secure Lock-Screen Incoming Call UI

Current finding: Android lock-screen full-screen calls can appear when the app has already been started and the background worker/foreground notification service is active. However, the implementation may briefly open or expose the normal app behind/around the call screen.

Required behavior:

- [ ] Phone locked -> incoming call appears.
- [ ] Lock-screen call UI shows only call-specific controls: answer, decline, and optional mute ringing.
- [ ] Normal app navigation is not accessible from the lock screen call surface.
- [ ] Chat list is not accessible while locked.
- [ ] Message contents are not visible while locked.
- [ ] Settings, contacts, calls history, and security pages are not accessible while locked.
- [ ] Back button does not reveal normal app content while locked.
- [ ] Recents/app switcher does not reveal message content.
- [ ] Decline while locked returns to lock screen.
- [ ] Answer while locked shows only active call UI.
- [ ] End while locked returns to lock screen or requires device/app unlock before app content appears.
- [ ] Tapping an incoming call notification while locked opens only the restricted call UI.
- [ ] Opening chats or any non-call screen from the call UI requires device unlock and app authentication when app lock/high-security mode is enabled.

Implementation requirements:

- [ ] Use an isolated lock-screen/full-screen call Activity or equivalent restricted route instead of the normal main app navigation stack.
- [ ] Do not render normal chat/settings content underneath the lock-screen call UI.
- [ ] Use `showWhenLocked` and `turnScreenOn` only for the restricted call surface.
- [ ] Notification answer/decline actions must not unlock or expose app content.
- [ ] After call end, the app task must not remain open to the chat list on the lock screen.

Acceptance criterion: incoming calls can be handled from the lock screen, but the normal app is not usable until the device and, where configured, the app are unlocked.

### Background Call Delivery Limits

Current finding: lock-screen calls can appear when the app is alive and the background worker or foreground service is active, but delivery is not generally reliable after long idle, OS process kill, force-stop, battery restrictions, or missing push/wakeup infrastructure.

Supported states to verify and document:

- [ ] App foregrounded.
- [ ] App backgrounded but alive.
- [ ] Phone locked while foreground service/background worker is active.

Limited or unsupported states to verify and document:

- [ ] App force-stopped.
- [ ] App process killed by the OS.
- [ ] App after long idle.
- [ ] Battery optimization blocks background work.
- [ ] Device reboot without reopening Notrus.
- [ ] No push or platform wakeup mechanism configured.

Tests:

- [ ] Incoming call while app foregrounded.
- [ ] Incoming call 1 minute after backgrounding.
- [ ] Incoming call 5 minutes after backgrounding.
- [ ] Incoming call 15 minutes after backgrounding.
- [ ] Incoming call after screen locked.
- [ ] Incoming call after battery optimization restrictions.
- [ ] Incoming call after app process killed, if claimed as supported.
- [ ] Incoming call after device reboot, if claimed as supported.
- [ ] Settings and docs clearly explain which states are unsupported.

Acceptance criterion: either calls are reliable in the claimed background states, or the app clearly explains exact limitations and does not advertise calls as generally reliable.

### macOS To Android Stuck Ringing

Current finding: when macOS calls Android, Android can receive and answer, but macOS can keep looping outgoing ringback forever instead of transitioning into accepted/connecting/connected.

Required behavior:

- [ ] Android sends an authenticated `call-accepted` or `call-answer` event immediately when the user answers.
- [ ] Relay stores and broadcasts the accepted/answer event.
- [ ] macOS receives the update without manual sync.
- [ ] macOS stops outgoing ringback within 500 ms-1 s on a normal connection.
- [ ] macOS transitions from ringing to accepted/connecting.
- [ ] macOS transitions to connected only when the agreed connected state or media path is ready.
- [ ] Android and macOS converge on the same call state.
- [ ] If media fails, both sides show failed/retry/end instead of endless ringing.

Debug checklist:

- [ ] Confirm Android actually posts the answer event.
- [ ] Confirm answer event signature/authentication passes.
- [ ] Confirm call ID, thread ID, and device/session matching are correct.
- [ ] Confirm macOS live event stream receives the generic wake-up.
- [ ] Confirm macOS call sync handles answer events without manual sync.
- [ ] Confirm macOS does not ignore the answer as stale or invalid.
- [ ] Confirm stale missed/timeout events cannot override an accepted call.
- [ ] Confirm stale ringing state cannot continue after an accepted/answer event.
- [ ] Confirm WebRTC answer/SDP exchange completes.

Acceptance criterion: macOS must never continue ringing after Android has accepted the call.

### Ringing And Call Sound Behavior

Incoming call sound:

- [ ] Android incoming calls use proper system ringtone behavior where possible.
- [ ] macOS incoming calls use a proper incoming call sound, not a short notification beep.
- [ ] Incoming sound rings until answered, declined, missed, ended, or timed out.
- [ ] Incoming sound stops immediately on answer/decline/end/missed/timeout.
- [ ] Incoming sound respects silent/DND/focus modes as much as possible.
- [ ] Incoming sound respects Notrus notification/call sound settings.
- [ ] Hidden notification mode can still ring without exposing caller identity.
- [ ] Muted chats follow the defined muted-call behavior.

Outgoing ringback:

- [ ] Android outgoing calls use a longer natural ringback tone with a natural repeat interval.
- [ ] macOS outgoing calls use a longer natural ringback tone with a natural repeat interval.
- [ ] Outgoing ringback does not sound like repeated short notification beeps.
- [ ] Outgoing ringback stops immediately on answer, decline, timeout, failure, or hangup.

State binding:

- [ ] Incoming ringtone plays only during incoming ringing.
- [ ] Outgoing ringback plays only during outgoing ringing.
- [ ] No ringing during connecting.
- [ ] No ringing during connected.
- [ ] No ringing during ended, failed, missed, declined, busy, or timed-out states.
- [ ] No endless ringtone or ringback loops.

Acceptance criterion: calls sound like real calls, not notification beeps, and every sound stops on the correct state transition.

### Timer, Delay, And State Convergence

Current finding: accepted/connected state updates can still lag by several seconds, timers can be behind or jump, macOS may need manual sync, and ghost calls can still appear.

Required behavior:

- [ ] Separate accepted from media-connected.
- [ ] Send answer/accepted events immediately.
- [ ] Stop outgoing ringback immediately on accepted.
- [ ] Do not start the connected timer while still only ringing.
- [ ] Use a shared `connectedAt` timestamp when both sides agree the call is connected.
- [ ] Smooth-correct timer drift instead of visibly jumping from 0 to several seconds.
- [ ] Reject stale offers and stale terminal events.
- [ ] Final states are final and cannot be overridden by older ringing/missed/timeout events.
- [ ] Android and macOS converge to the same state quickly.
- [ ] macOS call updates do not require manual sync.
- [ ] No ghost calls and no ghost timers.

Acceptance criterion: no 4-second timer lag, no timer jump, no endless ringing, and no ghost calls.

### Incoming Call Display Setting

Required setting: incoming call display.

- [ ] Full-screen call screen.
- [ ] Notification only.

Additional split settings:

- [ ] When app is open: full call screen or compact in-app banner/pill.
- [ ] When phone is locked/backgrounded: full-screen restricted call UI or notification only.

Rules:

- [ ] Only one primary incoming-call presentation mode is active.
- [ ] Full-screen mode does not also show a duplicate normal notification alert, except for platform-required ongoing service notification.
- [ ] Notification-only mode does not open full-screen UI automatically.
- [ ] Notification tap while locked opens only restricted call UI.
- [ ] Normal app access requires unlock/authentication.
- [ ] Settings persist after restart.

### Updated Priority Order

1. Fix macOS -> Android stuck ringing bug.
2. Fix call state machine so accepted calls stop ringback immediately.
3. Fix lock-screen call UI so it does not expose normal app content.
4. Fix background call delivery reliability or clearly document limits.
5. Fix proper incoming ringtone and outgoing ringback sounds.
6. Fix timer delay and `connectedAt` sync.
7. Fix macOS no-manual-sync call updates.
8. Fix ghost calls and stale state convergence.
9. Fix audio routing.
10. Re-test full-screen versus notification-only modes.
11. Re-test debug and release builds.
12. Only then treat calls as stable.

## 1) Normal-Mode Sync Prerequisite

Normal mode should feel as fast as possible. Privacy mode and high-risk mode may intentionally add delay, batching, or jitter to reduce timing correlation.

### Modes

Normal mode:

- [ ] Messages appear as quickly as possible.
- [ ] The authenticated event stream triggers immediate sync.
- [ ] No artificial timing delay.
- [ ] No unnecessary batching delay.
- [ ] Delivery and read receipts update quickly.
- [ ] Notifications arrive quickly where the platform allows it.
- [ ] UI updates immediately after sync result.
- [ ] Security is not weakened.

Privacy mode:

- [ ] Timing delays are allowed.
- [ ] Batching is allowed.
- [ ] Jitter is allowed.
- [ ] Event timing may be intentionally blurred.
- [ ] Documentation explains the speed/privacy tradeoff.
- [ ] User understands privacy mode may feel slower.

High-risk mode:

- [ ] Stronger timing protection is allowed.
- [ ] Read receipts are disabled.
- [ ] Notifications are hidden.
- [ ] More aggressive batching or jitter is allowed.

### Fast Sync Requirements

- [ ] Keep `/api/events` authenticated.
- [ ] Keep event payload generic: `sync-required`.
- [ ] Do not expose `threadId`, `senderId`, call reason, or sync reason in the event payload.
- [ ] Client syncs immediately when an event arrives.
- [ ] Client debounces only duplicate events, not normal single events.
- [ ] Use a short debounce window, for example 50-150 ms.
- [ ] Avoid long artificial delays in normal mode.
- [ ] Avoid waiting for manual refresh.
- [ ] Avoid polling as the main path.
- [ ] Use polling only as fallback.
- [ ] Reconnect SSE/WebSocket quickly after disconnect.
- [ ] Show connection state.
- [ ] Show last sync time.
- [ ] Avoid duplicate sync storms.
- [ ] Avoid full UI rebuild after every sync.
- [ ] Incrementally merge new messages.
- [ ] Prioritize active chat sync.
- [ ] Prioritize foreground sync.
- [ ] Background sync may be slower depending on OS limits.
- [ ] Do not decrypt on the UI thread.
- [ ] Do not block message appearance on heavy attachment loading.
- [ ] Do not block message appearance on full conversation re-materialization.
- [ ] Message row appears as soon as decrypted.
- [ ] Attachments can load later.
- [ ] Receipts can update later.

### Fast Sync Architecture

- [ ] Persistent authenticated event connection.
- [ ] Event payload only says `sync-required`.
- [ ] Client immediately calls `/api/sync/state` or a lighter delta endpoint.
- [ ] Client merges only changed threads/messages.
- [ ] UI updates active chat first.
- [ ] Chat list updates after active chat.
- [ ] Attachments and thumbnails load lazily.
- [ ] Decryption runs off the main thread.
- [ ] Duplicate events are coalesced.
- [ ] Backoff only after real failures.

Optional delta sync:

- [ ] Add lightweight delta sync endpoint if full sync remains too expensive.
- [ ] Client sends last sync cursor.
- [ ] Relay returns only new or changed records.
- [ ] Delta sync still requires session authentication.
- [ ] Delta sync does not leak more metadata than full sync.
- [ ] Delta sync respects retention and revocation.
- [ ] Delta sync does not allow cross-user state fetch.

### Fast Sync Tests

- [ ] Message sent from Android appears on macOS without manual sync.
- [ ] Message sent from macOS appears on Android without manual sync.
- [ ] Message appears in active chat quickly in normal mode.
- [ ] Message appears in chat list quickly in normal mode.
- [ ] Delivery receipt appears quickly in normal mode.
- [ ] Read receipt appears quickly in normal mode when enabled.
- [ ] Privacy mode intentionally delays or batches if configured.
- [ ] Normal mode has no privacy-mode delay.
- [ ] Reconnect after relay restart.
- [ ] Reconnect after network loss.
- [ ] No duplicate messages after reconnect.
- [ ] No event payload metadata leak.
- [ ] No UI freeze during fast sync.
- [ ] No full chat flicker during fast sync.

Acceptance criterion: normal mode feels close to instant. Privacy mode may be slower, but only intentionally and with documentation.

Current implementation note:

- Android and macOS now use an 85 ms normal-mode live-event debounce and retain a longer 360 ms privacy-mode debounce before the existing privacy jitter.
- Automatic live sync publishes thread/message updates before the heavier transparency/device refresh path. That refresh is scheduled in the background and throttled so normal incoming messages feel faster without removing the security checks.
- Duplicate live events are coalesced while an automatic sync is in flight, with one follow-up sync retained so bursts do not create sync storms or drop the latest wake-up.
- Regression coverage: `npm run test:fast-sync-gate`.

## 2) Call Security Principles

Calls are not messages with audio. They need a separate security and reliability model.

Required properties:

- [ ] Call signaling is authenticated.
- [ ] Call media is encrypted end to end.
- [ ] Relay never sees audio/video plaintext.
- [ ] Relay cannot silently join calls.
- [ ] Call participants are verified.
- [ ] Call state is shown clearly.
- [ ] Missed calls sync across devices.
- [ ] Call notifications work.
- [ ] Call metadata is documented.
- [ ] Call IP leakage is documented.
- [ ] TURN relay behavior is documented.
- [ ] Calls do not weaken normal messaging security.

Recommended technical direction:

- [ ] Use WebRTC for audio/video transport.
- [ ] Require DTLS-SRTP for media encryption.
- [ ] Bind WebRTC setup to existing Notrus identities.
- [ ] Sign call offers, answers, and ICE candidates.
- [ ] Verify call signaling sender identity.
- [ ] Investigate Insertable Streams and SFrame later for stronger app-layer media E2EE where platform support allows it.
- [ ] Use STUN/TURN for NAT traversal.
- [ ] TURN relays encrypted media only.
- [ ] TURN never decrypts media.
- [ ] Call metadata docs explain IP/TURN tradeoffs.

Important: WebRTC transport encryption is not enough wording by itself. Notrus must bind call signaling and media setup to Notrus identities so a malicious relay/signaling server cannot replace offers or answers without detection.

## 3) Call Signaling

Signaling should use the existing secure relay model or dedicated call routes with the same auth/capability standards.

Signaling message types:

- [ ] `call-offer`
- [ ] `call-answer`
- [ ] `call-ice-candidate`
- [ ] `call-ringing`
- [ ] `call-accepted`
- [ ] `call-rejected`
- [ ] `call-ended`
- [ ] `call-busy`
- [ ] `call-timeout`
- [ ] `call-missed`
- [ ] `call-renegotiate`
- [ ] `call-media-updated`
- [ ] `call-error`

Security requirements:

- [ ] Every call signaling event is authenticated.
- [ ] Sender is derived from session/capability, not request body.
- [ ] User cannot send signaling as another user.
- [ ] User cannot signal into a thread they are not part of.
- [ ] Revoked device cannot signal.
- [ ] Expired session/capability cannot signal.
- [ ] Deleted/deactivated account cannot signal.
- [ ] Signaling is bound to thread ID and call ID.
- [ ] Signaling includes nonce/unique event ID.
- [ ] Replayed signaling is ignored.
- [ ] Old offers expire.
- [ ] Old ICE candidates expire.
- [ ] Relay does not leak detailed call signaling in generic event payloads.
- [ ] Call signaling does not expose media keys to relay.

Call ID requirements:

- [ ] Generate random unguessable call ID.
- [ ] Bind call ID to thread ID.
- [ ] Bind call ID to caller identity.
- [ ] Bind call ID to callee/group participants.
- [ ] Expire call ID after call ends or times out.
- [ ] Prevent call ID reuse.
- [ ] Store minimal call state.

Transport options:

- [ ] Use existing message/mailbox capability system for call signaling.
- [ ] Or create dedicated `/api/calls/...` routes.
- [ ] Dedicated routes use the same auth/capability model.
- [ ] Event stream only wakes clients with generic `sync-required` or `call-sync-required`.
- [ ] Actual call details are fetched through authenticated sync.

Acceptance criterion: a malicious relay can forward, drop, or delay call signaling, but cannot impersonate users or inject trusted call state.

Current implementation note:

- The relay exposes authenticated opaque call signaling at `/api/mailboxes/{mailboxHandle}/call-signals`, scoped by the same mailbox capability model used for routine encrypted message delivery.
- Accepted call signaling records require a fresh event ID, random call ID, supported call kind, opaque encrypted payload, and sender signature over the call ID, thread ID, event ID, kind, timestamp, sender ID, and encrypted payload.
- Sender identity is derived from the mailbox capability. The request body cannot choose the sender or thread.
- Replayed event IDs are rejected. Call signaling records are short-lived and pruned by `CALL_SIGNAL_RETENTION_MS`.
- SSE wakeups remain generic `sync-required`; the relay does not expose call reason, thread ID, or sender ID in event payloads.
- Authenticated clients can fetch relay ICE configuration through `GET /api/calls/ice-servers`; unauthenticated requests fail closed.
- Regression coverage: `npm run test:call-signaling`.
- Completion gate: `npm run test:calls-complete-gate` must pass before calls can be described as checklist-complete or stable. It is intentionally separate from the current text-messaging security suite because it must fail until real native media exists.

Open work before voice calls:

- Native Android/macOS peer media engine integration on top of the linked WebRTC packages and local microphone capture.
- Real microphone capture, media transport, and audio-route handling.
- Client-side encryption/identity binding around the WebRTC offer/answer flow.
- Media-backed in-call UI, durable call history/missed-call records, media foreground service behavior, and notification action hardening.
- Native media use of TURN configuration and user-facing IP privacy warnings.
- Current Android/macOS call controls send signed `call-offer`, `call-accepted`, `call-rejected`, and `call-ended` state and can prepare local microphone capture; they deliberately show peer media negotiation as pending until SDP/ICE offer-answer transport is implemented.

## 4) One-To-One Encrypted Voice Calls

Voice calls come before video calls.

Caller flow:

- [ ] User taps voice call.
- [ ] App checks relay connection.
- [ ] App checks contact availability if known.
- [ ] App creates call ID.
- [ ] App creates WebRTC peer connection.
- [ ] App obtains microphone permission.
- [ ] App creates signed/authenticated offer.
- [ ] App sends offer through Notrus signaling.
- [ ] UI shows "Calling..."

Receiver flow:

- [ ] App receives call event.
- [ ] App validates caller identity.
- [ ] App checks call is for this user/thread.
- [ ] App shows incoming call screen.
- [ ] App requests microphone permission if needed.
- [ ] User accepts or rejects.
- [ ] On accept, app creates answer.
- [ ] App sends signed/authenticated answer.
- [ ] Media starts only after both sides are verified.

During call:

- [ ] Show caller/contact name.
- [ ] Show verified/unverified status.
- [ ] Show call duration.
- [ ] Show mute state.
- [ ] Show speaker/audio output state.
- [ ] Show connection quality.
- [ ] Show reconnecting state.
- [ ] Show encryption/security info.
- [ ] Support hang up.
- [ ] Support mute/unmute.
- [ ] Support speaker, earpiece, and Bluetooth routing.
- [ ] Support background audio where platform allows it.

End flow:

- [ ] Send `call-ended` event.
- [ ] Store call history entry.
- [ ] Sync missed/ended call state.
- [ ] Clean local call media state.
- [ ] Stop microphone capture.
- [ ] Release audio focus/session.

## 5) Voice Call UI And Permissions

Android UI:

- [ ] Incoming call screen.
- [ ] Outgoing call screen.
- [ ] In-call screen.
- [ ] Lock-screen notification or call notification where appropriate.
- [ ] Mute button.
- [ ] Speaker button.
- [ ] Bluetooth route support.
- [ ] End call button.
- [ ] Connection quality indicator.
- [ ] Encryption/security info.
- [ ] Missed call item in chat.
- [ ] Call history in chat.

macOS UI:

- [ ] Incoming call window/banner.
- [ ] Outgoing call state.
- [ ] In-call panel.
- [ ] Mute button.
- [ ] Audio input selector.
- [ ] Audio output selector.
- [ ] End call button.
- [ ] Connection quality indicator.
- [ ] Encryption/security info.
- [ ] Missed call item in chat.
- [ ] Call history in chat.
- [ ] Notification for incoming/missed call.

Android permissions and lifecycle:

- [ ] Request microphone permission only when needed.
- [ ] Explain why microphone permission is needed.
- [ ] Handle denied permission.
- [ ] Handle "do not ask again".
- [ ] Use foreground service for ongoing call if needed.
- [ ] Show persistent call notification.
- [ ] Handle audio focus.
- [ ] Handle Bluetooth/headset changes.
- [ ] Handle screen off.
- [ ] Handle app background.

macOS permissions and lifecycle:

- [ ] Request microphone permission.
- [ ] Handle denied permission.
- [ ] Explain permission.
- [ ] Handle input device changes.
- [ ] Handle output device changes.
- [ ] Handle app background.
- [ ] Handle sleep/wake.

Acceptance criterion: user can make and receive stable voice calls on Android and macOS without exposing audio plaintext to the relay.

## 6) Voice Call Encryption And Identity Binding

Minimum requirement:

- [ ] WebRTC media encryption enabled.
- [ ] Signaling authenticated through Notrus identity/session.
- [ ] Offer/answer/candidates bound to call ID.
- [ ] Offer/answer/candidates bound to thread ID.
- [ ] Offer/answer/candidates bound to sender identity.
- [ ] Caller/callee identity shown in UI.
- [ ] Security number/verification state shown.
- [ ] Warn if contact identity changed before call.
- [ ] Warn if contact is unverified in high-security mode.
- [ ] Do not allow relay to replace offer/answer without detection.
- [ ] Do not allow another participant to hijack call ID.

Stronger optional app-layer media E2EE:

- [ ] Investigate WebRTC Insertable Streams.
- [ ] Investigate SFrame support.
- [ ] Derive call media key from existing E2EE session or a call-specific handshake.
- [ ] Rotate media encryption keys during long calls.
- [ ] Authenticate media key agreement with Notrus identity.
- [ ] Display call verification code or emoji.
- [ ] Provide short authentication string if needed.

Do not promise app-layer media E2EE until it is implemented and tested on native Android and macOS.

## 7) STUN, TURN, And IP Privacy

STUN:

- [x] STUN server config.
- [ ] Default STUN documented.
- [ ] Self-hosted STUN option.
- [ ] Explain that peer-to-peer calls may reveal IP addresses to peers.
- [ ] Allow disabling direct P2P in high-privacy mode.
- [x] Validate STUN URLs.
- [ ] Avoid hardcoded third-party servers without documentation.

TURN:

- [x] TURN server config.
- [ ] Self-hosted TURN guide.
- [x] TURN credentials are short-lived when `NOTRUS_TURN_SHARED_SECRET` is configured.
- [x] TURN credentials are scoped by a privacy-preserving user bucket.
- [ ] TURN relays encrypted media only.
- [ ] TURN does not see media plaintext.
- [x] TURN readiness is shown in Android/macOS call settings.
- [ ] Relay operator docs explain TURN metadata.
- [x] Android/macOS settings include a privacy-mode force-TURN preference; native media still needs to enforce it.
- [ ] Warn if no TURN server is configured and call may fail behind NAT.
- [ ] Warn if public third-party TURN is used.

IP privacy modes:

- [ ] Normal mode prefers direct peer connection when possible and uses TURN fallback.
- [ ] Private mode can prefer TURN and warns about IP leakage.
- [ ] High-risk mode forces TURN when configured.
- [ ] High-risk mode disables direct P2P candidates if possible.
- [ ] High-risk mode disables local network candidates where appropriate.
- [ ] High-risk mode avoids third-party STUN/TURN without warning.

Tests:

- [ ] Direct P2P call works on same network.
- [ ] Call works across NAT with STUN.
- [ ] Call works via TURN.
- [ ] Call fails clearly without TURN when NAT blocks it.
- [ ] High-privacy mode does not expose direct candidates when configured.
- [x] TURN credentials expire when REST credentials are configured.
- [ ] TURN media remains encrypted.
- [ ] Call info shows direct versus relayed connection.

Acceptance criterion: users understand whether calls may expose IP addresses, and high-risk users can choose safer routing.

## 8) Call Metadata Privacy

Document relay-visible metadata:

- [ ] Call started.
- [ ] Call ended.
- [ ] Caller/callee.
- [ ] Thread ID or call ID.
- [ ] Call duration.
- [ ] Missed call.
- [ ] Rejected call.
- [ ] Busy status.
- [ ] ICE candidate exchange timing.
- [ ] TURN usage.
- [ ] IP address/network metadata.
- [ ] Device online state.
- [ ] Group call participants later.

Minimization:

- [ ] Event stream remains generic.
- [ ] Call details fetched through authenticated sync.
- [ ] Do not expose call reason in public event payload.
- [ ] Avoid precise duration in relay store if not needed.
- [ ] Store missed call event minimally.
- [ ] Store call history locally where possible.
- [ ] Allow disabling call history sync if desired.
- [ ] Short retention for call signaling events.
- [ ] Short retention for missed call markers.
- [ ] Do not log call offers, answers, or candidates in production.
- [ ] Do not log IP candidates unnecessarily.
- [ ] Redact TURN credentials from logs.

Privacy settings:

- [ ] Allow calls on/off.
- [ ] Allow calls from contacts only.
- [ ] Allow calls from verified contacts only.
- [ ] Disable read/call activity indicators in privacy mode.
- [ ] Hide missed call details on lock screen.
- [ ] High-risk mode can disable calls entirely.
- [ ] High-risk mode can force TURN.

Acceptance criterion: call metadata is documented and minimized as much as possible.

## 9) Call Spam And Abuse Control

Anti-spam:

- [ ] Rate limit call offers per user.
- [ ] Rate limit call offers per IP.
- [ ] Rate limit failed calls.
- [ ] Rate limit missed call notifications.
- [ ] Block repeated ringing spam.
- [ ] Contact-only calling setting.
- [ ] Verified-only calling setting.
- [ ] Block user prevents calls.
- [ ] Muted chat suppresses ringing when configured.
- [ ] Archived chat behavior is defined.
- [ ] Unknown contact call behavior is defined.
- [ ] Group call invite rate limit later.

User controls:

- [ ] Block caller.
- [ ] Report caller.
- [ ] Mute call notifications.
- [ ] Disable calls globally.
- [ ] Disable calls per contact/group.
- [ ] Do-not-disturb mode.
- [ ] Quiet hours.
- [ ] Reject call with message.
- [ ] Busy state.

Tests:

- [ ] Call spam rate-limited.
- [ ] Blocked user cannot call.
- [ ] Muted chat does not ring when configured.
- [ ] Archived chat behavior works.
- [ ] Unknown user cannot call when contacts-only enabled.
- [ ] Verified-only calls enforce verification state.
- [ ] Repeated missed calls are throttled.

Acceptance criterion: calls cannot become a harassment vector.

## 10) Call Notifications

Android:

- [ ] Incoming call notification.
- [ ] Full-screen intent only when appropriate and policy-compliant.
- [ ] Persistent ongoing call notification.
- [ ] Answer action.
- [ ] Decline action.
- [ ] Mute action if possible.
- [ ] Missed call notification.
- [ ] Notification opens call/chat.
- [ ] Lock-screen privacy respected.
- [ ] Hidden caller mode in privacy settings.
- [ ] Vibration/ringtone configurable.
- [ ] Do not show plaintext message preview in call notification.
- [ ] Background restrictions handled.
- [ ] Foreground service for ongoing calls if needed.

macOS:

- [ ] Incoming call notification.
- [ ] Missed call notification.
- [ ] Notification opens correct chat/call.
- [ ] Sound setting.
- [ ] Privacy setting for caller name.
- [ ] Ongoing call indicator/window.
- [ ] Handle app not focused.
- [ ] Handle app minimized.
- [ ] Handle system notification permission denied.

Privacy:

- [ ] Hide caller name when notification privacy is hidden.
- [ ] Show "Incoming Notrus call" instead of contact name in hidden mode.
- [ ] No call details on lock screen in high-risk mode.
- [ ] Missed call details hidden when configured.

Tests:

- [ ] Android incoming call notification.
- [ ] Android answer from notification.
- [ ] Android decline from notification.
- [ ] Android missed call notification.
- [ ] macOS incoming call notification.
- [ ] macOS missed call notification.
- [ ] Hidden notification mode.
- [ ] Full preview mode.
- [ ] Muted chat no ringing.
- [ ] Background incoming call.

Acceptance criterion: incoming calls are reliable without leaking more than the user allows.

## 11) Voice Call Reliability

Network behavior:

- [ ] Handle network changes.
- [ ] Handle Wi-Fi to mobile switch.
- [ ] Handle mobile to Wi-Fi switch.
- [ ] Handle VPN changes.
- [ ] Handle relay reconnect.
- [ ] Handle ICE restart.
- [ ] Handle TURN fallback.
- [ ] Handle temporary packet loss.
- [ ] Handle high latency.
- [ ] Handle low bandwidth.
- [ ] Handle NAT failure.
- [ ] Handle peer disconnect.
- [ ] Show reconnecting state.
- [ ] End call after clear timeout.
- [ ] Do not leave ghost active calls.

Audio quality:

- [ ] Echo cancellation.
- [ ] Noise suppression if available.
- [ ] Automatic gain control if appropriate.
- [ ] Bluetooth headset support.
- [ ] Wired headset support.
- [ ] Speaker mode.
- [ ] Earpiece mode on Android.
- [ ] Microphone mute.
- [ ] Audio route switching.
- [ ] Audio interruption handling.
- [ ] Call volume behavior.

Tests:

- [ ] Normal Wi-Fi call.
- [ ] Mobile network call.
- [ ] Bad network call.
- [ ] Peer goes offline.
- [ ] Relay restarts during signaling.
- [ ] TURN fallback.
- [ ] Audio route switch.
- [ ] Bluetooth connect/disconnect.
- [ ] App background/foreground.
- [ ] Screen locked.
- [ ] Call timeout.
- [ ] Missed call.

Acceptance criterion: voice calls feel reliable enough before video work starts.

## 12) Voice Call UX

In-call UI:

- [ ] Contact name.
- [ ] Avatar/initials.
- [ ] Verification status.
- [ ] Call duration.
- [ ] Connection quality.
- [ ] Mute button.
- [ ] Speaker/output button.
- [ ] End call button.
- [ ] Security info button.
- [ ] Reconnecting indicator.
- [ ] Error message if call fails.
- [ ] Haptic feedback for answer/end/mute if enabled.
- [ ] Smooth transitions.
- [ ] No flicker.
- [ ] No overlay glitch.

Chat integration:

- [ ] Outgoing call item.
- [ ] Incoming call item.
- [ ] Missed call item.
- [ ] Rejected call item.
- [ ] Call duration item after completion.
- [ ] Call failed item.
- [ ] Tap call item to call again.
- [ ] Long-press/right-click call item actions.
- [ ] Call history sync across own devices if supported.
- [ ] Call history deletion behavior defined.

Settings:

- [ ] Enable/disable calls.
- [ ] Contacts-only calls.
- [ ] Verified-only calls.
- [ ] Ringtone/vibration.
- [ ] Notification privacy.
- [ ] Force TURN in privacy mode.
- [ ] Microphone permission status.
- [ ] Audio device selection on macOS.
- [ ] Default audio route.

Acceptance criterion: calls feel like part of the messenger, not a debug feature.

## 13) Voice Call Security Tests

Auth tests:

- [ ] Unauthenticated call offer rejected.
- [ ] User cannot call as another user.
- [ ] User cannot answer as another user.
- [ ] User cannot end another user's call.
- [ ] User cannot send ICE candidates into unrelated thread.
- [ ] Non-participant cannot join call signaling.
- [ ] Revoked device cannot call.
- [ ] Expired session cannot call.
- [ ] Expired capability cannot send signaling.
- [ ] Deleted account cannot call.

Replay/tamper tests:

- [ ] Replayed offer rejected/ignored.
- [ ] Replayed answer rejected/ignored.
- [ ] Replayed ICE candidate ignored.
- [ ] Tampered offer rejected.
- [ ] Tampered answer rejected.
- [ ] Tampered call ID rejected.
- [ ] Tampered thread ID rejected.
- [ ] Old call event ignored.
- [ ] Duplicate call-end ignored safely.

Metadata tests:

- [ ] Event payload does not include caller/callee/thread ID.
- [ ] Event payload only triggers sync.
- [ ] Relay logs do not include offer/answer/candidates in production.
- [ ] TURN credentials not logged.
- [ ] Missed call metadata retention works.
- [ ] Call signaling expires.

Client tests:

- [ ] Android to Android call.
- [ ] Android to macOS call.
- [ ] macOS to Android call.
- [ ] macOS to macOS call.
- [ ] Incoming call while app open.
- [ ] Incoming call while app backgrounded.
- [ ] Incoming call while device locked.
- [ ] Call during active text sync.
- [ ] Call after identity change warning.
- [ ] Call after device revoke.

Acceptance criterion: calls have the same authorization quality as messages.

## 14) Video Calls Later

Do not add video until voice is stable.

Prerequisites:

- [ ] Voice calls stable.
- [ ] Call signaling tested.
- [ ] TURN configured.
- [ ] IP privacy documented.
- [ ] Notifications working.
- [ ] Call spam controls working.
- [ ] Call UI stable.
- [ ] No major battery/performance issues.
- [ ] Voice calls work cross-platform.
- [ ] Security tests passing.

Video features:

- [ ] Camera permission.
- [ ] Camera preview.
- [ ] Remote video view.
- [ ] Switch camera on Android.
- [ ] Select camera on macOS.
- [ ] Turn camera on/off.
- [ ] Mute/unmute microphone.
- [ ] Speaker/output controls.
- [ ] Picture-in-picture if supported later.
- [ ] Screen orientation handling.
- [ ] Background behavior documented.
- [ ] Low-bandwidth mode.
- [ ] Video quality adaptation.
- [ ] Connection quality indicator.
- [ ] End call.
- [ ] Video call history item.

Video privacy:

- [ ] Camera off by default until user enables it.
- [ ] Clear camera permission prompt.
- [ ] Camera indicator visible.
- [ ] No screenshots/thumbnails stored without permission.
- [ ] No video frame logging.
- [ ] No preview cached to disk.
- [ ] Blur/hide video on app switcher if possible.
- [ ] Lock screen privacy.
- [ ] High-risk mode can disable video calls.

Video performance:

- [ ] Hardware encoding where available.
- [ ] Adaptive bitrate.
- [ ] Avoid UI thread frame processing.
- [ ] Avoid heavy blur during video.
- [ ] Battery usage tested.
- [ ] Thermal behavior tested.
- [ ] Low-end Android tested.
- [ ] Base Mac tested.

Video tests:

- [ ] Android to Android video.
- [ ] Android to macOS video.
- [ ] macOS to Android video.
- [ ] macOS to macOS video.
- [ ] Camera permission denied.
- [ ] Camera switch.
- [ ] Camera off/on.
- [ ] Network degradation.
- [ ] TURN fallback.
- [ ] Background/foreground.
- [ ] Call downgrade from video to voice.
- [ ] Video disabled in high-risk mode.

Acceptance criterion: video does not ship until voice is reliable and performance, battery, and privacy tradeoffs are handled.

## 15) Group Calls Much Later

Do not start group calls until:

- [ ] One-to-one voice stable.
- [ ] One-to-one video stable.
- [ ] Group membership security stable.
- [ ] Group metadata model documented.
- [ ] TURN/SFU decision made.
- [ ] Group call privacy tradeoffs documented.

Mesh group calls:

- [ ] Simpler for small groups.
- [ ] More bandwidth per participant.
- [ ] Harder on mobile battery.
- [ ] Better for small private groups.

SFU-based group calls:

- [ ] More scalable.
- [ ] Server sees more metadata.
- [ ] Server routes encrypted media.
- [ ] Needs stronger app-layer E2EE if possible.
- [ ] More complex deployment.

Group call metadata:

- [ ] Relay/SFU sees group call participants.
- [ ] Relay/SFU sees call timing.
- [ ] Relay/SFU sees media-flow metadata.
- [ ] Document clearly.
- [ ] High-risk mode may disable group calls.

Acceptance criterion: group calls are not added until one-to-one calls are mature.

## 16) Deployment Requirements

Relay config:

- [x] Calls enabled/disabled flags.
- [x] Call signaling retention.
- [ ] Max active calls per user.
- [x] Max call duration health field if configured.
- [x] Rate limits for call offers.
- [x] STUN server config.
- [x] TURN server config.
- [x] TURN credential generation.
- [x] TURN credential expiry.
- [x] Privacy mode call settings on native clients.
- [ ] Call metadata retention.

Self-hosting docs:

- [x] How to enable call signaling.
- [x] How to configure STUN.
- [x] How to configure TURN.
- [ ] How to run coturn.
- [ ] Firewall ports.
- [ ] HTTPS requirement.
- [ ] NAT requirements.
- [ ] Mobile background limitations.
- [ ] IP privacy explanation.
- [ ] Troubleshooting guide.

`/api/health` should expose, before calls are considered deployable:

- [x] Calls enabled.
- [x] Voice enabled.
- [x] Video enabled.
- [x] TURN configured yes/no.
- [ ] Relay privacy mode.
- [x] Call retention.
- [x] Max call duration.
- [x] Legacy routes disabled.
- [x] Signaling protocol version.

Acceptance criterion: self-hosters can enable calls without accidentally creating an insecure deployment.

## 17) Call Logging And Retention

Server:

- [ ] Do not log call offers.
- [ ] Do not log call answers.
- [ ] Do not log ICE candidates.
- [ ] Do not log TURN credentials.
- [ ] Do not log call tokens.
- [ ] Do not log media keys.
- [ ] Do not log IP candidates unless debug mode is explicitly enabled.
- [ ] Debug mode warning if enabled.
- [ ] Call signaling expires quickly.
- [ ] Missed call markers expire or are local-only where possible.

Client:

- [ ] Do not log audio data.
- [ ] Do not log video frames.
- [ ] Do not log media keys.
- [ ] Do not log offer/answer/candidate in production logs.
- [ ] Do not include call state in crash reports unless redacted.
- [ ] Clear call temp state after end.
- [ ] Clear failed call state after timeout.

Tests:

- [ ] Logs do not contain offer marker.
- [ ] Logs do not contain answer marker.
- [ ] Logs do not contain ICE candidate marker.
- [ ] Logs do not contain TURN credential marker.
- [ ] Expired call signaling pruned.
- [ ] Ended call state cleaned.

Acceptance criterion: calls do not add a sensitive logging surface.

## 18) UX Warnings

Show clear warnings when:

- [ ] Microphone permission denied.
- [ ] Camera permission denied later.
- [ ] Relay unreachable.
- [ ] TURN not configured.
- [ ] Direct P2P may reveal IP address.
- [ ] Contact identity changed.
- [ ] Contact unverified in high-security mode.
- [ ] Call failed due to network.
- [ ] Call failed due to NAT.
- [ ] Call unavailable in privacy/high-risk mode.
- [ ] App cannot receive background calls reliably due to OS restriction.

Preferred wording:

- Bad: "ICE failed."
- Better: "The call could not connect through your network. Configure a TURN server or try another network."
- Bad: "Permission denied."
- Better: "Microphone access is disabled. Enable it to make voice calls."
- Bad: "Peer connection failed."
- Better: "The encrypted call could not be established. Your relay is reachable, but the devices could not connect for media."

Acceptance criterion: users understand call failures without seeing raw WebRTC errors.

## 19) Rollout Plan

Phase 0: Faster sync

- [ ] Normal mode immediate event-triggered sync.
- [ ] Privacy mode keeps delay/batching.
- [ ] UI update without flicker.
- [ ] Active chat prioritized.
- [ ] Delta sync considered.
- [ ] Tests pass.

Phase 1: Call signaling only

- [ ] Call offer/answer/candidate routes/events.
- [ ] Auth tests.
- [ ] Replay/tamper tests.
- [ ] Generic event wakeups.
- [ ] No media yet.
- [ ] UI prototype hidden behind feature flag.

Phase 2: One-to-one voice alpha

- [ ] Android to Android voice.
- [ ] Android to macOS voice.
- [ ] macOS to macOS voice.
- [ ] Basic call UI.
- [ ] Microphone permission.
- [ ] Hang up.
- [ ] Mute.
- [ ] Basic notifications.
- [ ] STUN/TURN config.
- [ ] Feature flag enabled only for testers.

Phase 3: Voice beta

- [ ] Call spam controls.
- [ ] Missed calls.
- [ ] Call history in chat.
- [ ] Better notifications.
- [ ] Audio routing.
- [ ] Reconnect handling.
- [ ] TURN fallback.
- [ ] Privacy settings.
- [ ] IP privacy docs.
- [ ] Security tests.
- [ ] Performance tests.

Phase 4: Voice stable

- [ ] Voice works reliably cross-platform.
- [ ] No major battery issue.
- [ ] No major metadata leak.
- [ ] No auth bypass.
- [ ] Self-hosting docs complete.
- [ ] TURN docs complete.
- [ ] Privacy docs complete.
- [ ] Logs redacted.
- [ ] Feature no longer hidden.

Phase 5: Video alpha

- [ ] Camera permissions.
- [ ] One-to-one video.
- [ ] Camera on/off.
- [ ] Device selection.
- [ ] Video UI.
- [ ] Performance tests.

Phase 6: Video beta/stable

- [ ] Adaptive bitrate.
- [ ] TURN fallback.
- [ ] Battery/thermal tests.
- [ ] Privacy controls.
- [ ] Video call docs.
- [ ] Video security tests.

## Final Priority List

Implement in this order:

1. Normal-mode fast sync.
2. Delta/incremental sync if needed.
3. Call signaling model.
4. Call auth/replay/tamper tests.
5. STUN/TURN configuration.
6. One-to-one voice call prototype.
7. Voice call UI.
8. Voice call notifications.
9. Voice call reliability/reconnect.
10. Voice call metadata/IP privacy docs.
11. Voice call stable release.
12. Video call prototype.
13. Video call privacy/performance hardening.
14. Group calls much later.

## Release Rule

Do not add video first. Do not add group calls first.

Do not ship calls until:

- [ ] Normal text sync is already fast and reliable.
- [ ] Call signaling is authenticated.
- [ ] Event payloads remain generic.
- [ ] Revoked/expired devices cannot signal.
- [ ] Call metadata is documented.
- [ ] IP/TURN behavior is documented.
- [ ] Voice calls work cross-platform.
- [ ] Notifications work.
- [ ] Call spam is controlled.
- [ ] Logs do not contain call secrets.

Product wording when voice calls are added:

> Notrus supports encrypted one-to-one voice calls using authenticated Notrus call signaling and encrypted WebRTC media. Calls may reveal network metadata such as timing and, depending on routing mode, IP addresses. High-privacy users can configure TURN-only routing where available.
