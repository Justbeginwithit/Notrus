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
    console.error(`fast-sync-gate: ${message}`);
    process.exit(1);
  }
}

const androidModel = read("native/android/NotrusAndroid/app/src/main/java/com/notrus/android/ui/NotrusViewModel.kt");
const macModel = read("native/macos/NotrusMac/Sources/AppModel.swift");
const relay = read("server.js");
const roadmap = read("docs/security/encrypted-calls-roadmap.md");

assert(
  androidModel.includes("NORMAL_MODE_LIVE_SYNC_DEBOUNCE_MS = 85L") &&
    androidModel.includes("PRIVACY_MODE_LIVE_SYNC_DEBOUNCE_MS = 360L"),
  "Android must keep normal-mode live sync debounce short while preserving privacy-mode timing blur"
);

assert(
  androidModel.includes("refreshSecurityInline = interactiveSync || state.transparency == TransparencyVerificationResult.empty") &&
    androidModel.includes("scheduleBackgroundSecurityRefresh()"),
  "Android automatic live sync must publish messages before heavier security/device refresh work"
);

assert(
  androidModel.includes("liveSyncInFlight") &&
    androidModel.includes("liveSyncFollowUpThreadId") &&
    androidModel.includes("preferredThreadId = preferredThreadId ?: state.selectedThreadId"),
  "Android live sync must coalesce duplicate events without dropping a follow-up update"
);

assert(
  macModel.includes("normalModeLiveSyncDebounceNs: UInt64 = 85_000_000") &&
    macModel.includes("privacyModeLiveSyncDebounceNs: UInt64 = 360_000_000"),
  "macOS must keep normal-mode live sync debounce short while preserving privacy-mode timing blur"
);

assert(
  macModel.includes("let refreshSecurityInline = !automatic || transparency == .empty") &&
    macModel.includes("scheduleBackgroundSecurityRefresh()"),
  "macOS automatic live sync must publish messages before heavier security/device refresh work"
);

assert(
  macModel.includes("liveSyncNeedsFollowUp") &&
    macModel.includes("if liveSyncInFlight") &&
    macModel.includes("scheduleLiveSyncFromEvent()"),
  "macOS live sync must coalesce duplicate events without dropping a follow-up update"
);

const syncPayloadMatch = relay.match(/sendSseEvent\(listener\.response,\s*"sync",\s*\{([\s\S]*?)\}\s*\);/);
assert(syncPayloadMatch, "relay must broadcast sync events through sendSseEvent");
const syncPayloadBody = syncPayloadMatch[1];
assert(
  syncPayloadBody.includes('event: "sync-required"') &&
    !syncPayloadBody.includes("threadId") &&
    !syncPayloadBody.includes("reason"),
  "relay SSE payload must remain generic and must not include threadId or reason"
);

assert(
  roadmap.includes("Fast Sync Requirements") &&
    roadmap.includes("short debounce window, for example 50-150 ms"),
  "encrypted calls roadmap must continue to require fast normal-mode sync before calls"
);

console.log("fast-sync-gate: normal-mode fast sync invariants passed");
