# Stable Polish Gate

This gate tracks the non-cryptographic quality work required before Notrus is called stable. Security still matters first, but a stable secure messenger must also feel smooth, predictable, native, and visually consistent.

## Required Product Bar

Stable UI must be:

- smooth in chat list and message list scrolling
- flicker-free when opening, closing, restoring, and rapidly switching chats
- free of visible old/new chat overlay during navigation and live sync
- responsive while syncing, decrypting, sending, importing, exporting, and handling attachments
- visually consistent across Android and macOS
- predictable for archive, delete, search, notification, receipt, and sync state
- subtle and non-noisy in its haptic confirmations, with a visible off switch
- free of prototype/debug-looking primary surfaces
- respectful of Android remove-animations and macOS reduce-motion preferences

## Android Implementation Rules

- Keep message and conversation lists lazy with stable item keys.
- Use content types for high-volume lazy message rows so Compose can reuse item composition more predictably.
- Keep chat detail content keyed by thread ID and avoid selection transitions that keep old and new chats mounted visibly at the same time.
- Reset thread-scoped transient state when the selected thread changes, including menu/search/action state and pending composer attachments.
- Keep sync materialization, crypto, JSON processing, and attachment preparation off the UI thread.
- Do not show full-screen sync/loading indicators for silent automatic sync.
- Normal-mode live events should use a short debounce and publish chat/message updates before heavier background security/device refreshes. Privacy mode may keep longer timing blur.
- Avoid `animateContentSize` on high-frequency message bubbles because receipt/edit/search changes can otherwise create keyboard and list jitter.
- Avoid `animateContentSize` on large rows, detail expanders, or other scroll-heavy surfaces.
- Prefer compact details rows or dedicated sheets/pages over large nested collapsible sections.
- Keep message search in top chrome, not as a large inline panel inside the conversation body.
- Keep notification, archive, delete, search, and receipt behavior consistent with macOS wording.
- Use subtle in-app haptics for send, long-press/message actions, archive, delete, mute, read/privacy setting changes, account export/import success, failed sends, and security-sensitive warnings.
- Respect the app-level Haptic feedback setting and Android system haptic/vibration controls; do not vibrate for every sync update or incoming message outside normal notification settings.

## macOS Implementation Rules

- Use lazy message rendering for long histories.
- Key the conversation detail view by thread ID so popovers, message search, and edit state cannot leak across chats.
- Precompute per-message receipt/info metadata once per thread render instead of rebuilding receipt maps in every row.
- Avoid rebuilding published lists when a sync result is unchanged.
- Normal-mode live events should use a short debounce and publish chat/message updates before heavier background security/device refreshes. Privacy mode may keep longer timing blur.
- Auto-scroll to the latest message after layout yields, and avoid repeated corrective scrolls that look like jitter.
- Respect `accessibilityReduceMotion` for chat/search scrolling.
- Keep the conversation surface as a clean native Mac layout, with heavy glass/box effects reserved for small cards rather than large scrolling regions.
- Prefer native context menus, search fields, sidebars, and keyboard-friendly flows.
- Use `NSHapticFeedbackManager` only as optional, hardware-dependent confirmation for sends, message actions, archive/delete/mute, export/import success, and important warnings.
- If a Mac has no compatible haptic device, the haptic path must safely do nothing and the UI must still show visible state.

## Manual Profiling Before Stable

Run these on release or profileable builds, not only debug builds:

- Android startup, chat list scroll, message list scroll, open chat, send message, live receive, attachment row, notification-triggered sync.
- macOS launch, sidebar scroll, message list scroll, open thread, live sync update, send/receive, attachment row.
- At least 50 chats, 5 archived chats, 5 groups, one 1000+ message chat, one large group, several attachments, active receipts, active notifications, and live sync.
- Rapidly switch chats 20 times, including archived/restored chats, group chats, a long chat, and a chat receiving a live message during selection.
- Slow relay/network test with reconnect and live event fallback.

Pass criteria:

- no visible flicker, white flash, or stacked old/new chat panel
- no stale message menu, edit popover, attachment action, or search highlight after switching chats
- no full chat-list flash during sync
- no frozen UI during sync, decrypt, send, attachment save, or search typing
- smooth normal scrolling in chat list, message list, settings, and security surfaces

## Current Automated Gate

Run:

```sh
npm run test:stable-polish-gate
```

This is a static quality gate. It does not replace Android Studio Profiler, Perfetto, Instruments, or real-device testing, but it prevents obvious regressions in the current polish work.
