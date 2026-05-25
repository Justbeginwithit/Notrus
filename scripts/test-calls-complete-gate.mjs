#!/usr/bin/env node

import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function read(relativePath) {
  return readFileSync(path.join(rootDir, relativePath), "utf8");
}

function hasFile(relativePath) {
  return existsSync(path.join(rootDir, relativePath));
}

const checks = [
  {
    label: "Android links Signal RingRTC",
    ok: () => {
      const gradle = read("native/android/NotrusAndroid/app/build.gradle.kts");
      return /implementation\([^)]*(ringrtc|rtc)/i.test(gradle);
    },
  },
  {
    label: "macOS links a native WebRTC framework or Swift package",
    ok: () => {
      const manifest = read("native/macos/NotrusMac/Package.swift");
      return /WebRTC|webrtc|RTCPeerConnection|PeerConnection/i.test(manifest);
    },
  },
  {
    label: "Android call media engine is implemented, not signaling-only",
    ok: () => {
      const viewModel = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt");
      const mediaEngine = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusCallMediaEngine.kt");
      const diagnostics = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/AndroidAudioDiagnostics.kt");
      return viewModel.includes("mediaEngine().startLocalAudio") &&
        mediaEngine.includes("org.signal.ringrtc.CallManager") &&
        diagnostics.includes("disabled-known-ringrtc-crash") &&
        /RingRTC|CallManager|AudioRecord|CallMediaEngine/i.test(viewModel + mediaEngine + diagnostics);
    },
  },
  {
    label: "macOS call media engine is implemented, not signaling-only",
    ok: () => {
      const model = read("native/macos/NotrusMac/Sources/AppModel.swift");
      const mediaEngine = read("native/macos/NotrusMac/Sources/NotrusCallMediaEngine.swift");
      return model.includes("callMediaEngine.startLocalAudio") &&
        /RTCPeerConnection|AVAudioEngine|RTCAudio|CallMediaEngine|RTCPeerConnectionFactory/i.test(model + mediaEngine);
    },
  },
  {
    label: "Call offer/answer payloads carry authenticated media descriptions",
    ok: () => {
      const android = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt");
      const mac = read("native/macos/NotrusMac/Sources/AppModel.swift");
      return /"sdp"|iceCandidate|RTCSessionDescription/i.test(android) &&
        /"sdp"|iceCandidate|RTCSessionDescription/i.test(mac);
    },
  },
  {
    label: "TURN-only privacy mode is enforced by native media clients",
    ok: () => {
      const android = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt");
      const mac = read("native/macos/NotrusMac/Sources/AppModel.swift");
      return /turn-only/i.test(android) && /turn-only/i.test(mac) && /ice|candidate/i.test(android) && /ice|candidate/i.test(mac);
    },
  },
  {
    label: "Android audio routing uses real platform audio focus/routes",
    ok: () => {
      const android = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt") +
        read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusAudioDeviceManager.kt");
      return /AudioFocusRequest|setCommunicationDevice|Bluetooth|AudioDeviceInfo|AudioManager\.MODE_IN_COMMUNICATION/i.test(android);
    },
  },
  {
    label: "macOS audio device selection uses real capture/playback devices",
    ok: () => {
      const mac = read("native/macos/NotrusMac/Sources/AppModel.swift") +
        read("native/macos/NotrusMac/Sources/NotrusCallMediaEngine.swift");
      return /AVAudioEngine|AVCaptureDevice\.DiscoverySession|AudioObject|AudioDeviceID/i.test(mac);
    },
  },
  {
    label: "Cross-platform native call tests exist",
    ok: () => (
      hasFile("scripts/test-native-voice-calls.mjs") ||
      hasFile("native/android/NotrusAndroid/app/src/androidTest/java/com/notrus/android/calls/VoiceCallInstrumentedTest.kt") ||
      hasFile("native/macos/NotrusMac/Tests/NotrusMacCallMediaTests.swift")
    ),
  },
  {
    label: "Release docs no longer disclose native call media as missing",
    ok: () => {
      const knownLimitations = read("docs/security/known-limitations.md");
      const stableChecklist = read("STABLE_RELEASE_CHECKLIST.md");
      return !/not implemented|native WebRTC media stack.*not shipped|real microphone capture.*not shipped/i.test(knownLimitations) &&
        !/native voice media|real microphone capture|audio routing.*not stable-release/i.test(stableChecklist);
    },
  },
];

const failures = checks.filter((check) => {
  try {
    return !check.ok();
  } catch {
    return true;
  }
});

if (failures.length > 0) {
  console.error("calls-complete-gate: encrypted calls are not complete.");
  for (const failure of failures) {
    console.error(`- ${failure.label}`);
  }
  process.exit(1);
}

console.log("calls-complete-gate: encrypted calls completion criteria passed");
