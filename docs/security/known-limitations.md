# Known Security And Reliability Limitations

Current project label: beta.

## Security assurance

- Notrus is not independently audited.
- Scanner results must be refreshed for each release candidate.
- Emergency/high-risk readiness requires outside review and sustained real-world reliability evidence.

## Metadata

- The relay still sees some metadata, including timing, membership, and routing state.
- Notrus does not provide traffic-analysis resistance.
- Notrus does not provide anonymity.

## Messaging

- Direct messaging and group messaging have different security properties.
- Groups should not be described as equivalent to direct chats unless the exact group path is tested for the release.
- Groups currently support up to 32 members by default, with 3 to 12 members recommended for beta testing.
- Group device changes, account restores, and security-number changes must remain visible to users; they should not be treated as silent background repairs.
- Recovery and chat backup can change trust assumptions.
- Local message search is a planned local-only feature, not a relay-side plaintext search feature.
- Delete-for-everyone and message edit are not finished protocol features. Current local single-message deletion is local-only.

## Delivery

- Background notifications can be delayed by Android and network conditions.
- Relay downtime can interrupt send and sync.
- Users should keep a backup communication method for emergency situations.
- macOS local notifications require the app to still be running. They are not expected after full Quit/Command-Q in this build.

## Calls

- Encrypted one-to-one voice calls remain experimental. Authenticated opaque call signaling, signed media descriptions, authenticated ICE/STUN/TURN discovery, microphone permission gates, call UI surfaces, local call notifications, Android foreground call service coverage, call-history surfaces, and TURN-only routing metadata exist, but calls are not yet stable-grade.
- POCO/Xiaomi/Redmi HyperOS or Android 16 firmware should be treated as known-risk for calls unless diagnostics explicitly pass. Native WebRTC/RingRTC audio paths have crashed or failed on this device class, so current clients may block calls or fail them defensively rather than retrying into a crash loop.
- Known active blockers include lock-screen call UI containment on Android, unreliable delivery outside foreground/alive-service states, macOS-to-Android stuck ringing after Android answers, ringtone/ringback state binding, timer delay/`connectedAt` convergence, ghost/stale call state handling, audio routing, and cross-platform media transport validation.
- Operators still need correctly configured TURN for difficult NATs, and users should understand that call timing, connection attempts, and network routing metadata can be visible to the relay or TURN operator.
- Video calls and group calls remain later features and must follow [encrypted-calls-roadmap.md](encrypted-calls-roadmap.md), including IP/TURN documentation, spam controls, notification privacy, logging redaction, performance testing, and cross-platform tests before release.
