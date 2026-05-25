#!/usr/bin/env node

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function read(relativePath) {
  return readFileSync(path.join(rootDir, relativePath), "utf8");
}

function assert(condition, message) {
  if (!condition) {
    console.error(`calls-roadmap: ${message}`);
    process.exit(1);
  }
}

const roadmapPath = "docs/security/encrypted-calls-roadmap.md";

assert(existsSync(path.join(rootDir, roadmapPath)), `missing ${roadmapPath}`);

const roadmap = read(roadmapPath);
const stableChecklist = read("STABLE_RELEASE_CHECKLIST.md");
const knownLimitations = read("docs/security/known-limitations.md");
const metadataExposure = read("docs/security/metadata-exposure.md");
const selfHostingSecurity = read("docs/security/self-hosting-security.md");
const releaseVerification = read("docs/security/release-verification.md");
const relay = read("server.js");
const androidGradle = read("native/android/NotrusAndroid/app/build.gradle.kts");
const androidVerification = read("native/android/NotrusAndroid/gradle/verification-metadata.xml");
const macPackage = read("native/macos/NotrusMac/Package.swift");
const androidModels = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/model/Models.kt");
const androidRelay = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/relay/RelayClient.kt");
const androidUi = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusAndroidApp.kt");
const androidViewModel = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt");
const androidCallService = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/notifications/NotrusCallService.kt");
const macModels = read("native/macos/NotrusMac/Sources/Models.swift");
const macRelay = read("native/macos/NotrusMac/Sources/RelayClient.swift");
const macApp = read("native/macos/NotrusMac/Sources/NotrusMacApp.swift");
const macModel = read("native/macos/NotrusMac/Sources/AppModel.swift");

const requiredRoadmapMarkers = [
  "Status: calls remain experimental",
  "Current Blocking Call Bug Checklist",
  "Secure Lock-Screen Incoming Call UI",
  "Background Call Delivery Limits",
  "macOS To Android Stuck Ringing",
  "Ringing And Call Sound Behavior",
  "Timer, Delay, And State Convergence",
  "Incoming Call Display Setting",
  "one-to-one voice calls first",
  "video calls later",
  "Group Calls Much Later",
  "Keep `/api/events` authenticated",
  "event payload generic: `sync-required`",
  "Do not expose `threadId`, `senderId`, call reason, or sync reason",
  "Prioritize active chat sync",
  "Do not decrypt on the UI thread",
  "Use WebRTC for audio/video transport",
  "Require DTLS-SRTP",
  "Bind WebRTC setup to existing Notrus identities",
  "Sign call offers, answers, and ICE candidates",
  "GET /api/calls/ice-servers",
  "Insertable Streams",
  "SFrame",
  "STUN",
  "TURN",
  "IP addresses",
  "Call metadata",
  "Rate limit call offers per user",
  "Incoming call notification",
  "Do not log call offers",
  "Do not log ICE candidates",
  "Logs do not contain TURN credential marker",
  "Completion gate: `npm run test:calls-complete-gate` must pass",
  "Privacy mode call settings on native clients",
  "Phase 0: Faster sync",
  "Phase 1: Call signaling only",
  "Phase 2: One-to-one voice alpha",
  "Phase 4: Voice stable",
  "Phase 5: Video alpha",
  "Phase 6: Video beta/stable",
  "Do not add video first",
  "Do not add group calls first",
];

for (const marker of requiredRoadmapMarkers) {
  assert(roadmap.includes(marker), `roadmap is missing required marker: ${marker}`);
}

assert(
  stableChecklist.includes(roadmapPath) && stableChecklist.includes("out of scope for the current stable text-messaging claim"),
  "stable release checklist must keep calls outside the current text-messaging stable claim"
);

assert(
  stableChecklist.includes("npm run test:calls-complete-gate"),
  "stable release checklist must include the encrypted-calls completion gate"
);

assert(
  knownLimitations.includes("Encrypted one-to-one voice calls remain experimental") &&
    knownLimitations.includes("signed media descriptions") &&
    knownLimitations.includes("microphone permission gates") &&
    knownLimitations.includes("local call notifications") &&
    knownLimitations.includes("Android foreground call service coverage") &&
    knownLimitations.includes("TURN-only routing metadata") &&
    knownLimitations.includes("Known active blockers include lock-screen call UI containment") &&
    knownLimitations.includes("macOS-to-Android stuck ringing") &&
    knownLimitations.includes("Video calls and group calls remain later features") &&
    knownLimitations.includes("encrypted-calls-roadmap.md"),
  "known limitations must disclose experimental voice-call scope and link the roadmap"
);

assert(
  metadataExposure.includes("Future call metadata") && metadataExposure.includes("Call event-stream payloads must remain generic"),
  "metadata docs must call out future call metadata and generic wakeups"
);

assert(
  selfHostingSecurity.includes("Future Calls") &&
    selfHostingSecurity.includes("NOTRUS_STUN_URLS") &&
    selfHostingSecurity.includes("NOTRUS_TURN_SHARED_SECRET") &&
    selfHostingSecurity.includes("GET /api/calls/ice-servers"),
  "self-hosting docs must warn that calls need explicit STUN/TURN deployment work"
);

assert(
  releaseVerification.includes("After every Android or macOS app change") &&
    releaseVerification.includes("Future official Android releases should include signed APKs"),
  "release verification docs must preserve the Android/macOS artifact and future signed APK convention"
);

assert(
  relay.includes("NOTRUS_STUN_URLS") &&
    relay.includes("NOTRUS_TURN_SHARED_SECRET") &&
    relay.includes("/api/calls/ice-servers") &&
    relay.includes("callIceServerConfigForSession"),
  "relay must expose authenticated STUN/TURN ICE configuration for future calls"
);

assert(
  androidGradle.includes("org.signal:ringrtc-android") &&
    androidVerification.includes("ringrtc-android") &&
    macPackage.includes("https://github.com/stasel/WebRTC.git") &&
    macPackage.includes(".product(name: \"WebRTC\", package: \"WebRTC\")"),
  "native clients must link pinned WebRTC/RingRTC packages before media engine work continues"
);

assert(
  androidModels.includes("data class RelayCallsHealth") &&
    androidRelay.includes("suspend fun callIceServers") &&
    androidUi.includes("RECORD_AUDIO") &&
    androidViewModel.includes("NotrusCallService") &&
    androidCallService.includes("startForeground") &&
    androidUi.includes("Start voice call") &&
    androidUi.includes("CallControlPanel") &&
    androidUi.includes("CallsScreen") &&
    androidUi.includes("Microphone") &&
    androidUi.includes("title = \"Calls\"") &&
    androidUi.includes("Force TURN in privacy mode"),
  "Android must expose signed call signaling controls and privacy-routing settings"
);

assert(
  macModels.includes("struct RelayCallsHealth") &&
    macRelay.includes("func callIceServers") &&
    macModel.includes("ensureMicrophonePermissionForCall") &&
    macModel.includes("func startVoiceCall") &&
    macApp.includes("Start encrypted voice call") &&
    macApp.includes("CallControlPanel") &&
    macApp.includes("MacCompactCallPill") &&
    macApp.includes("MacCallsView") &&
    macApp.includes("notrus-call-answer") &&
    macApp.includes("case calls") &&
    macApp.includes("Force TURN in privacy mode"),
  "macOS must expose signed call signaling controls and privacy-routing settings"
);

console.log("calls-roadmap: encrypted calls roadmap and release-boundary docs passed");
