#!/usr/bin/env node

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function read(relativePath) {
  return readFileSync(path.join(rootDir, relativePath), "utf8");
}

function assert(condition, message) {
  if (!condition) {
    console.error(`native-voice-calls: ${message}`);
    process.exit(1);
  }
}

const androidViewModel = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt");
const androidMainActivity = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/MainActivity.kt");
const androidIncomingCallActivity = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/IncomingCallActivity.kt");
const androidMedia = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusCallMediaEngine.kt");
const androidAudioDiagnostics = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/AndroidAudioDiagnostics.kt");
const androidAudioDeviceManager = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusAudioDeviceManager.kt");
const androidManifest = read("native/android/NotrusAndroid/app/src/main/AndroidManifest.xml");
const androidNotifications = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/notifications/NotrusNotificationCenter.kt");
const androidCallService = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/notifications/NotrusCallService.kt");
const androidNotificationService = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/notifications/NotrusNotificationService.kt");
const androidNotificationPrefs = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/notifications/NotrusNotificationPrefs.kt");
const androidBackgroundWorker = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/notifications/NotrusBackgroundSyncWorker.kt");
const androidUi = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusAndroidApp.kt");
const androidProguard = read("native/android/NotrusAndroid/app/proguard-rules.pro");
const macModel = read("native/macos/NotrusMac/Sources/AppModel.swift");
const macMedia = read("native/macos/NotrusMac/Sources/NotrusCallMediaEngine.swift");
const macRingRtcBridge = read("native/macos/NotrusMac/Sources/NotrusRingRtcDesktopBridge.swift");
const macRingRtcHelper = read("native/macos/NotrusMac/Sources/Resources/NotrusRingRtcDesktopHelper.mjs");
const macPackage = read("native/macos/NotrusMac/Package.swift");
const macPackageScript = read("scripts/package-mac-app.sh");
const packageJson = read("package.json");
const packageLock = read("package-lock.json");

for (const [name, source] of [
  ["Android", androidViewModel],
  ["macOS", macModel],
]) {
  assert(source.includes("mediaDescription"), `${name} call payload must carry an authenticated media description`);
  assert(source.includes("\"sdp\""), `${name} call payload must include SDP`);
  assert(source.includes("iceCandidates"), `${name} call payload must include an ICE candidate field`);
  assert(source.includes("turn-only"), `${name} call payload must preserve TURN-only routing policy`);
  assert(source.includes("notrus-signed-call-signal-v1"), `${name} media setup must be bound to the signed call signal`);
  assert(!source.includes("native-media-pending"), `${name} must not advertise pending media`);
}
assert(androidViewModel.includes("signal-ringrtc-call-manager"), "Android call payloads must advertise the Signal RingRTC call engine");
assert(macModel.includes("signal-ringrtc-call-manager"), "macOS call payloads must advertise the Signal RingRTC call engine");
assert(macPackage.includes('.process("Resources")'), "macOS SwiftPM builds must include the RingRTC desktop helper resource");
assert(packageJson.includes('"@signalapp/ringrtc": "2.69.1"'), "macOS desktop RingRTC dependency must be pinned to the published 2.69.1 package");
assert(packageLock.includes('"node_modules/@signalapp/ringrtc"') && packageLock.includes('"version": "2.69.1"'), "macOS desktop RingRTC dependency must be locked");
assert(
  macPackageScript.includes("node_modules/@signalapp/ringrtc") &&
    macPackageScript.includes("SWIFT_RESOURCE_BUNDLE_PATH") &&
    macPackageScript.includes("NotrusMac_NotrusMac.bundle") &&
    macPackageScript.includes("Contents/Resources/NotrusMac_NotrusMac.bundle") &&
    macPackageScript.includes("find \"$APP_PATH/Contents/Resources/node_modules/@signalapp/ringrtc\"") &&
    macPackageScript.includes("*.node") &&
    macPackageScript.includes("! -name darwin"),
  "macOS release packaging must copy and codesign the RingRTC native Node helper"
);

assert(
  androidViewModel.includes('signal.kind == "call-offer"') &&
    !androidViewModel.includes('(signal.kind == "call-offer" || signal.kind == "call-ringing")'),
  "Android must not recreate incoming calls from remote ringing updates"
);
assert(
  macModel.includes('candidate.signal.kind == "call-offer"') &&
    !macModel.includes('(candidate.signal.kind == "call-offer" || candidate.signal.kind == "call-ringing")'),
  "macOS must not recreate incoming calls from remote ringing updates"
);

assert(/CallManager|RingRTC|CallMediaEngine/i.test(androidMedia), "Android RingRTC call media engine must exist");
assert(androidProguard.includes("-keep class org.signal.ringrtc.**"), "Android release builds must keep Signal RingRTC classes");
assert(androidProguard.includes("-keep class org.webrtc.**"), "Android release builds must keep Signal WebRTC classes");
assert(androidMedia.includes("org.signal.ringrtc.CallManager"), "Android voice calls must use Signal RingRTC as the call engine");
assert(
  androidMedia.includes("onSendOffer") &&
    androidMedia.includes("onSendAnswer") &&
    androidMedia.includes("onSendIceCandidates") &&
    androidMedia.includes("onSendCallMessage") &&
    androidMedia.includes("receivedCallMessage") &&
    androidViewModel.includes("ringRtcPayload") &&
    androidViewModel.includes("ringRtcIceCandidates") &&
    androidViewModel.includes('"call-opaque"') &&
    androidViewModel.includes("description.ringRtcPayload != null"),
  "Android must transport RingRTC opaque offer/answer/candidate/call-message payloads instead of hand-rolling raw SDP"
);
assert(
  androidMedia.includes("CallManager.CallEvent.LOCAL_CONNECTED") &&
    androidMedia.includes("CallManager.CallEvent.REMOTE_CONNECTED") &&
    androidMedia.includes("audioControlReady = true") &&
    androidMedia.includes("if (audioControlReady)") &&
    androidMedia.includes("lastAppliedAudioEnabled == desiredAudioEnabled") &&
    androidMedia.includes("retryApplyDesiredAudioEnabled(\"after proceed\")") &&
    androidMedia.includes("ringrtc-local-audio-pending") &&
    androidViewModel.includes("CallPhase.Connecting") &&
    androidViewModel.includes("RingRTC media connected."),
  "Android must not mark calls connected or enable microphone until RingRTC reports a real media connection"
);
assert(
  androidAudioDeviceManager.includes("AUDIOFOCUS_GAIN") &&
    androidAudioDeviceManager.includes("isKnownBluetoothFragileDevice") &&
    androidAudioDeviceManager.includes("xiaomi") &&
    androidAudioDeviceManager.includes("poco"),
  "Android call audio routing must avoid fragile Bluetooth setup on Xiaomi/POCO devices"
);
assert(
  !androidMedia.includes("offer.callId?.let { runCatching { callManager.messageSent(it) } }") &&
    !androidMedia.includes("answer.callId?.let { runCatching { callManager.messageSent(it) } }") &&
    androidViewModel.includes("markCurrentSignalSent()") &&
    androidViewModel.includes("markCurrentSignalFailed()"),
  "Android must acknowledge RingRTC signaling only after relay delivery succeeds"
);
assert(
  androidMedia.includes("isKnownXiaomiWebRtcCrashRuntime") &&
    androidAudioDiagnostics.includes("disabled-known-ringrtc-crash") &&
    androidAudioDiagnostics.includes("PeerConnection.getLocalDescription / nativeGetLocalDescription") &&
    androidViewModel.includes("callAudioCompatibilityRejection()") &&
    androidViewModel.includes("requireCallAudioSupportedForNativeMedia()") &&
    androidViewModel.includes('status.startsWith("disabled")'),
  "Android must block known Android 16 RingRTC native offer crash runtimes before media startup"
);
assert(
  androidViewModel.includes("Signal RingRTC microphone setup failed."),
  "Android must surface Signal RingRTC audio failures as a clear call error instead of crashing"
);
assert(
  androidAudioDiagnostics.includes("runLocalAudioDiagnostics") &&
    androidAudioDiagnostics.includes("Record 2 seconds") &&
    androidAudioDiagnostics.includes("Play local test tone") &&
    androidAudioDiagnostics.includes("media stream, 48 kHz stereo") &&
    androidAudioDiagnostics.includes("AudioTrack.MODE_STREAM") &&
    androidAudioDiagnostics.includes("ToneGenerator") &&
    androidAudioDiagnostics.includes("setPreferredDevice") &&
    androidAudioDiagnostics.includes("disabled-known-ringrtc-crash") &&
    androidAudioDiagnostics.includes("isKnownXiaomiWebRtcCrashRuntime"),
  "Android must include local audio diagnostics before relying on native WebRTC"
);
assert(
  androidMedia.includes("runNativeDiagnostics") &&
    androidMedia.includes("Signal RingRTC runtime") &&
    androidMedia.includes("RingRTC call manager"),
  "Android must isolate RingRTC initialization and CallManager diagnostics"
);
assert(
  androidViewModel.includes("runAudioCallDiagnostics") &&
    androidViewModel.includes("allowUnsafeNativeDiagnostics") &&
    androidViewModel.includes("private var callMediaEngine: NotrusCallMediaEngine? = null") &&
    androidViewModel.includes("calls_experimental_audio_override") &&
    androidViewModel.includes("last_call_audio_failure") &&
    androidViewModel.includes("Calls are currently disabled on this device because the Android audio stack failed diagnostics."),
  "Android must expose diagnostics, tester override, and compatibility fallback for broken audio stacks"
);
assert(
  androidUi.includes("Developer audio diagnostics") &&
    androidUi.includes("Run diagnostics") &&
    androidUi.includes("Copy report") &&
    androidUi.includes("Unsafe native diagnostics"),
  "Android settings must expose safe call-audio diagnostics and a tester-only experimental override"
);
assert(/AVAudioEngine|RTCPeerConnection|RTCAudio|CallMediaEngine/i.test(macMedia), "macOS native call media engine must exist");
assert(
  macMedia.includes("NotrusRingRtcDesktopBridge") &&
    macMedia.includes("ringRtcPayload") &&
    macMedia.includes("ringRtcIceCandidates") &&
    macMedia.includes("ringRtcPlaceholderSdp") &&
    macMedia.includes("signal-ringrtc-call-manager") &&
    macModel.includes('"call-opaque"') &&
    macModel.includes("postPendingRingRtcSignals") &&
    macModel.includes("processActiveCallTransportSignals") &&
    macModel.includes("markCurrentSignalSent") &&
    macModel.includes("markCurrentSignalFailed"),
  "macOS must transport RingRTC opaque offer/answer/candidate/call-message payloads instead of applying Android RingRTC payloads as raw SDP"
);
assert(
  macMedia.includes("prewarmMicrophoneCapture()") &&
    macMedia.includes("Signal RingRTC desktop call engine is ready; macOS microphone capture is prewarmed for this call."),
  "macOS RingRTC calls must prewarm microphone capture in the Notrus process before handing media to the helper"
);
assert(
  macRingRtcBridge.includes("NOTRUS_RINGRTC_MODULE_ROOT") &&
    macRingRtcBridge.includes("Bundle.main.resourceURL") &&
    macRingRtcBridge.includes("createOffer") &&
    macRingRtcBridge.includes("createAnswer") &&
    macRingRtcBridge.includes("applyRemoteSignal") &&
    macRingRtcBridge.includes("drainPendingSignals") &&
    macRingRtcBridge.includes("readabilityHandler") &&
    macRingRtcBridge.includes("standardError") &&
    macRingRtcBridge.includes("findExecutableInPath") &&
    !macRingRtcBridge.includes('return ("/usr/bin/env", ["node"])') &&
    macRingRtcBridge.includes("@unchecked Sendable"),
  "macOS must own a serialized Swift bridge to the desktop RingRTC helper, drain helper stderr, and only report availability with a real Node executable"
);
assert(
  macRingRtcHelper.includes("@signalapp/ringrtc") &&
    macRingRtcHelper.includes("RingRTC.startOutgoingCall(request.remoteUserId") &&
    macRingRtcHelper.includes("remoteUserId: request.remoteUserId") &&
    macRingRtcHelper.includes("remoteUuid: ringRtcUuidBytes(request.remoteUserId)") &&
    macRingRtcHelper.includes("handleCallingMessage") &&
    macRingRtcHelper.includes("OfferMessage") &&
    macRingRtcHelper.includes("AnswerMessage") &&
    macRingRtcHelper.includes("IceCandidateMessage") &&
    macRingRtcHelper.includes("OpaqueMessage") &&
    macRingRtcHelper.includes("setMicrophoneWarmupEnabled"),
  "macOS RingRTC helper must use the desktop RingRTC API with string user ids plus UUID bytes for opaque call messages"
);
assert(
  !macRingRtcHelper.includes('type: "hangup"') &&
    !macRingRtcHelper.includes('type: "busy"') &&
    macModel.includes('case "hangup", "busy":') &&
    androidAudioDeviceManager.includes("val routed = audioManager.setCommunicationDevice(targetDevice)"),
  "RingRTC terminal callbacks must not be relayed as fake media candidates and Android route refusal must be handled"
);
assert(
  androidViewModel.includes("currentCall.phase in terminalCallPhases()") &&
    androidViewModel.includes("currentCall.direction != CallDirection.Outgoing") &&
    macModel.includes("guard !terminalCallPhases.contains(currentCall.phase)") &&
    macModel.includes("currentCall.direction == .outgoing"),
  "Competing call offers must be closed as busy during any active call to prevent ghost-call loops"
);
assert(
  androidViewModel.includes('kind = if (updatedCall.phase == CallPhase.Failed) "call-error" else "call-ended"') &&
    androidViewModel.includes('routingStatus = "Android audio focus was lost."') &&
    androidViewModel.includes('kind = "call-error"'),
  "Android media failures must send terminal call state so peers do not keep ghost calls alive"
);
assert(
  androidMedia.includes("val callId: String? = null") &&
    androidMedia.includes("callId = currentExchange?.outerCallId") &&
    androidMedia.includes("manager?.drop(callId)") &&
    androidMedia.includes("private var audioEnableRetryJob: Job? = null") &&
    androidMedia.includes("currentExchange !== exchange") &&
    androidMedia.includes("audioEnableRetryJob?.cancel()") &&
    androidViewModel.includes("event.callId != null && event.callId != call.callId") &&
    androidViewModel.includes('event.callId == null && event.kind.startsWith("ringrtc-")'),
  "Android must bind RingRTC runtime callbacks/retries to the active Notrus call and drop stale native work"
);
assert(
  androidViewModel.includes("CALL_MEDIA_CONNECT_TIMEOUT_MS") &&
    androidViewModel.includes("scheduleCallMediaWatchdog") &&
    androidViewModel.includes("Call media did not become active.") &&
    androidViewModel.includes("stopLocalCallMedia(cancelWatchdog = false)") &&
    androidViewModel.includes("callAudioRouteSettleJob") &&
    androidViewModel.includes("settleCallAudioRoute") &&
    androidViewModel.includes("CALL_AUDIO_ROUTE_SETTLE_RETRY_MS"),
  "Android must fail stuck RingRTC media startup and retry communication route selection while the call engine settles"
);
assert(androidManifest.includes("android.permission.USE_FULL_SCREEN_INTENT"), "Android must request full-screen call intent capability");
assert(androidManifest.includes("android.permission.FOREGROUND_SERVICE_MICROPHONE"), "Android must request microphone foreground-service capability for active calls");
assert(
  androidManifest.includes('android:foregroundServiceType="microphone|dataSync"') ||
    androidManifest.includes('android:foregroundServiceType="dataSync|microphone"') ||
    androidManifest.includes('android:foregroundServiceType="microphone"'),
  "Android call foreground service must be declared as microphone-capable"
);
assert(
  androidCallService.includes("ServiceCompat.startForeground") &&
    androidCallService.includes("FOREGROUND_SERVICE_TYPE_MICROPHONE") &&
    androidCallService.includes("override fun onDestroy()") &&
    androidCallService.includes("context.stopService"),
  "Android call service must start foreground with the microphone service type and stop without background service restarts"
);
assert(
  androidNotificationService.includes("ServiceCompat.startForeground") &&
    androidNotificationService.includes("FOREGROUND_SERVICE_TYPE_DATA_SYNC") &&
    androidNotificationService.includes("NotrusBackgroundSyncWorker.enqueueImmediate(appContext)"),
  "Android background delivery service must use the declared dataSync foreground type and keep WorkManager fallback active"
);
assert(
  androidViewModel.indexOf("Starting foreground call audio service...") >= 0 &&
    androidViewModel.indexOf("Starting foreground call audio service...") < androidViewModel.indexOf("prepareLocalCallMedia(muted = false)") &&
    androidViewModel.indexOf("prepareLocalCallMedia(muted = call.muted)") > androidViewModel.indexOf("Starting foreground call audio service..."),
  "Android must start the foreground call service before opening WebRTC microphone capture"
);
assert(androidManifest.includes(".IncomingCallActivity"), "Android must declare a restricted incoming-call Activity");
assert(
  androidManifest.includes('android:excludeFromRecents="true"') &&
    androidManifest.includes('android:noHistory="true"') &&
    androidManifest.includes('android:showOnLockScreen="true"') &&
    androidManifest.includes('android:turnScreenOn="true"'),
  "Android restricted incoming-call Activity must not expose the normal task on the lock screen"
);
assert(
  androidIncomingCallActivity.includes("FLAG_SECURE") &&
    androidIncomingCallActivity.includes("IncomingCallScreen") &&
    androidIncomingCallActivity.includes("finishAndRemoveTask()") &&
    !androidIncomingCallActivity.includes("NotrusAndroidApp("),
  "Android lock-screen call UI must be isolated, protected, and free of normal app navigation"
);
assert(
  androidMainActivity.includes("openCallFromNotification") &&
    androidViewModel.includes("fun openCallFromNotification") &&
    !androidMainActivity.includes("openThreadFromNotification(\n                threadId = callId"),
  "Android call notification taps must not open normal chat navigation directly"
);
assert(androidNotifications.includes("setFullScreenIntent"), "Android incoming call notification must support full-screen presentation");
assert(
  androidNotifications.includes("IncomingCallActivity") &&
    androidNotifications.includes("EXTRA_RESTRICTED_CALL_SURFACE") &&
    androidNotifications.includes("EXTRA_CALLER_LABEL") &&
    androidNotifications.includes("restricted = true") &&
    androidNotifications.includes('callIntent(context, "answer:${call.callId}".hashCode()') &&
    androidNotifications.includes('callIntent(context, "decline:${call.callId}".hashCode()'),
  "Android incoming call notification, full-screen intent, and actions must target the restricted call surface"
);
assert(androidNotificationPrefs.includes("KEY_CALL_BACKGROUND_PRESENTATION"), "Android must persist incoming-call presentation settings");
assert(androidBackgroundWorker.includes("postCallNotification") && androidBackgroundWorker.includes('it.kind == "call-offer"'), "Android background worker must post incoming call offers");
assert(androidUi.includes("Incoming calls while app is open") && androidUi.includes("Incoming calls in background or lock screen"), "Android settings must expose foreground/background incoming-call presentation");
assert(androidViewModel.includes("callSensitive -> 25L"), "Android live sync must bypass message privacy debounce for call-sensitive updates");
assert(
  androidViewModel.includes('kind = "call-accepted"') &&
    androidViewModel.includes('kind = "call-answer"') &&
    androidViewModel.includes('kind == "call-offer" || kind == "call-answer"') &&
    androidViewModel.indexOf('kind = "call-accepted"') < androidViewModel.indexOf('kind = "call-answer"'),
  "Android must send lightweight accepted state before the heavier media answer"
);
assert(
  androidViewModel.includes("callSignalKindPriority") &&
    androidViewModel.includes('"call-answer" -> 80') &&
    androidViewModel.includes('"call-accepted" -> 70') &&
    androidViewModel.includes("latestCallSignal") &&
    androidViewModel.includes("resolveCompetingIncomingOffer"),
  "Android must prioritize real media answers over same-timestamp accepted states and resolve simultaneous call glare"
);
assert(
  macModel.includes('kind: "call-accepted"') &&
    macModel.includes('kind: "call-answer"') &&
    macModel.includes('kind == "call-offer" || kind == "call-answer"') &&
    macModel.indexOf('kind: "call-accepted"') < macModel.indexOf('kind: "call-answer"'),
  "macOS must send lightweight accepted state before the heavier media answer"
);
assert(
  macModel.includes("callSignalKindPriority") &&
    macModel.includes('case "call-answer": return 80') &&
    macModel.includes('case "call-accepted": return 70') &&
    macModel.includes("callSignalIsAfter") &&
    macModel.includes("resolveCompetingIncomingOffer"),
  "macOS must prioritize real media answers over same-timestamp accepted states and resolve simultaneous call glare"
);
assert(
  androidViewModel.includes("state.activeCall != null || (!liveEventsConnected && state.callsEnabled)") &&
    macModel.includes("self.activeCall != nil || (!self.liveEventsConnected && self.callsEnabled)"),
  "Android and macOS must keep polling during active calls even when live events appear connected"
);
assert(macModel.includes("delay = 25_000_000"), "macOS live sync must bypass message privacy debounce for call-sensitive updates");
assert(
  macModel.includes("3_800_000_000") &&
    !macModel.includes('"Tink", "Pop"'),
  "macOS outgoing ringback must not use short notification-style beep-beep sounds"
);
assert(androidUi.includes("slideOutHorizontally"), "Android chat enter/exit transition must include an exit slide");

console.log("native-voice-calls: native voice call media/signaling guardrails passed");
